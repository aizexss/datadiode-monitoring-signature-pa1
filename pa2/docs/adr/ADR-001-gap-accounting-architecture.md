# ADR-001. Structure of the gap-accounting module C7

- Status: accepted (2026-12-26)
- Context documents: `docs/specification.md` (FR-1…FR-10, NFR-1…NFR-4)

## Problem

The receiver must report which sequence numbers are missing per source and epoch, and whether each
gap is still pending or already lost (FR-1, FR-2). Where should this logic live, and where does it
get its data from? The PA1 receive path (C3 verify → C4 store with C6 replay window) is finished and
verified (193 tests, demo export hash fixed), and it is the security-critical part of the system.

## Options

**Option A. Incremental tracker inside the receive path.** A `GapTracker` object is called by
`Store.apply()` after every FORWARD (like C6 `ReplayWindow`). It keeps per source and epoch the
highest seq and an ordered set of open gap ranges, updates them in O(log g) per frame, saves its
state to a file next to the window state, and `GET /gaps` returns the current state.

**Option B. Separate read-side component.** C7 is split into
(1) `GapReader`: opens the receiver database **read-only** and returns record identifiers and
authentic `TOO_OLD` rejections;
(2) `GapAnalyzer`: a pure function `analyze(records, too_old, W, …) → report` with no I/O;
(3) the `/gaps` route of the read-only API, which validates query parameters and calls (1) and (2).
The report is computed on request from the database snapshot; nothing is stored.

## Comparison criteria (from the requirements)

| Criterion | Option A: tracker in the receive path | Option B: read-side reader + pure analyzer |
|---|---|---|
| NFR-4: PA1 receive path unchanged | Changes `Store.apply()` and adds a second state file; a fault in the tracker can stop or slow the receiver; PA1 checks must be re-argued | No line of the receive path changes; C7 only reads, through a read-only SQLite connection |
| NFR-1: reproducibility (same snapshot → same report) | A correct tracker gives the same gaps, but its state lives in a second file that must be kept consistent with the database; after a crash between commit and save they can disagree (the same problem C6 had to solve in PA1) | The report is a function of the snapshot only; row order is irrelevant (sorting) |
| Survives a receiver restart | Needs its own save/load, checksum and rebuild path (as C6 did in PA1) | Nothing to restore: the database is the single source of truth |
| Verification of the rules (AC-01…AC-11) | The tracker logic can be unit-tested alone, but its persistence, rebuild and integration with `Store.apply()` need signed frames and a database | Rules are checked on small in-memory lists, no database, no keys |
| Trust boundary | Tracker runs inside the receive path and sees every FORWARD, including future code paths | Reader only sees what is already stored (authenticated, accepted); it cannot write |
| Cost per report | O(1) — state is ready | O(N log N) for N stored records (about 3 ms for the 2 720 demo records, `results/ac_results.md`); NFR-2 allows < 1 s |
| Real-time alerts (push when a gap becomes LOST) | Natural: the tracker sees the transition | Not available; the operator polls `/gaps` |
| Implementation effort | One component, but persistence and rebuild logic | Three small components and a row format between reader and analyzer |

## Decision

**Option B.** The criteria are not equally weighted: NFR-4 and NFR-1 weigh most, because the receive path is the security-critical, already verified part, and a non-reproducible report cannot be checked against the specification. These two decide: the PA1 receive path stays byte-for-byte
the same and keeps its verified behaviour, and the report is a pure function of a database
snapshot, so every acceptance check is a deterministic test on a small list. The extra cost per
report is within NFR-2 for the project's data volume.

## Consequences

- Benefit: C7 cannot change verdicts, records or the export; a defect in C7 can at worst produce a
  wrong or failed report, never a lost or forged record. Rules are testable without network or keys.
- Accepted limitation: each report re-reads the identifiers of all stored records
  (O(N log N)); there are no push alerts; the report is a snapshot.
- Option A becomes preferable if (a) the receiver applies retention and deletes old records
  (a read-side report would then show deleted records as missing), (b) the database grows so large
  that a full scan per request breaks NFR-2, or (c) operators need an alarm at the moment a gap
  becomes LOST.
- Mapping to code: `src/owtel/gap_reader.py` (GapReader), `src/owtel/gap_analyzer.py`
  (GapAnalyzer), `src/owtel/api.py` route `/gaps` (see `docs/architecture.md`).

## Addendum (28.12.2026): extension to data quality analysis

After the preliminary review the scope grew from gap accounting to data quality analysis
(specification v1.1, FR-11…FR-15). The decision was re-checked against the same criteria:

- **Option B extends without new risk.** Freshness, plausibility and the verdict need only data
  that is already in the snapshot (`received_at`, payload). C7a reads them in the same read-only
  transaction (`read_quality_snapshot()`), a new pure function C7d `analyze_quality()` builds on
  `analyze()`, and C7c gets the route `/quality`. NFR-4 still holds: no table, column or verdict of
  PA1 changes, and the demo without fault options keeps its export SHA-256.
- **Option A would have grown worse.** A counter inside `Store.apply()` would now have to keep the
  last value, the reference value and the run length per parameter in a second state file, and every
  change of the limits table would require rebuilding that state from the database anyway.
- **New limitation.** The quality report reads all payloads (about 3 000 rows in the demo, measured
  in `results/ac_results.md`, well under NFR-2). Checks run when the report is requested, so a
  stuck sensor or a silent source is reported, not alarmed. A real-time alarm remains a reason for
  option A (consequence (c) above).
- Mapping to code: `src/owtel/quality_analyzer.py` (C7d), `gap_reader.read_quality_snapshot()`,
  `api.py` route `/quality`, CLI `python -m owtel.quality_report`.

**v1.2 (28.12.2026):** the optional sensor flag `quality` in the payload (FR-16) needs no change of
the decision: it is one more field read by the same pure function; no table or receive-path code
changes.
