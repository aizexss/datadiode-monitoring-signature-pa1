# Decisions taken on the AI clarification (Stage 2)

Clarification run: Claude Sonnet 5.5 (fresh agent, no project context), 2026-12-26,
prompt `clarification_prompt.md`, answer `clarification_response.md` (verbatim).
Decisions written by Claude Opus 5.5 at the author's request (see `docs/devlog.md`, row 16);
the resulting requirements are in `docs/specification.md` §3–4.

| AI question (response §C) | Decision | Where |
|---|---|---|
| 1. When does a gap become final? (A1) | Reading R3: PENDING while `seq > H − W` in the latest epoch; LOST when `seq ≤ H − W` or in an older epoch. Reason: exactly then the replay window (W = 64, rule R5) can never accept the frame, so the state is a fact of the receiver, not a guess about the channel. The reorder bound 16 is a channel-profile parameter and is not relied on. | FR-2, AC-03 |
| 2. “Lost” = never arrived or never accepted? (A2) | Never accepted (no stored record). Authentic TOO_OLD rejections are counted separately (`too_old_arrivals`). Frames that failed verification are not attributed: their (source, epoch, seq) are not trusted. | FR-6, AC-07 |
| 3. Start/end of the expected range, missing epochs (A3, A4) | Start at seq 0 in each epoch (the sender resets to 0). Tail after H: `tail_unknown: true`, counts are a lower bound. Absent epochs between stored ones: `missing_epochs`, not counted. | FR-1, FR-4, FR-5, AC-04, AC-06 |
| 4. First epoch number, per epoch or per source? | Per epoch, with a pooled per-source total. The first epoch is not assumed (the sender's default is 1 but configurable), so epochs before the first stored one are not reported. | FR-3, FR-5, AC-05 |
| 5. Loss-ratio formula (A5) | `lost / (H + 1)` per epoch; pooled per source; pending excluded; 6 decimals; an epoch always has H ≥ 0, so the denominator is never 0. | FR-3, AC-02, AC-05 |
| 6. Records deleted or duplicated? (A8) | No retention in PA1/PA2 (assumption, §7). Duplicate rows counted once (set semantics); the UNIQUE constraint makes them impossible in the store. | FR-9, AC-10 |
| 7. Snapshot or after the run? | Snapshot at any time. | §7 |
| 8. Configured sources with no records? | Not listed; `?source=` for such a source gives 404. | FR-10, AC-12 |
| 9. What does FR-6 (invalid input) cover? (A6) | Two inputs: stored rows → `GapInputError`, no partial report (fail closed); API parameters → 400. Large authentic gaps are valid and reported, marked `suspicious` above `jump_alert`. | FR-7, FR-9, FR-10, AC-08, AC-11, AC-12 |
| 10. Report format and size (A7) | Inclusive ranges, sorted; at most `max_gaps` per epoch; exact counts; `gaps_truncated`. | FR-8, AC-09 |
| 11. May the module rely on 16 and W = 64? | Relies only on W, passed as a parameter equal to the receiver's window size. | FR-2 |
| 12. Measurable NFR-2/3 (B2) | < 1 s for the demo database (3 000 records) and for a single 2^64-wide gap; ≤ `max_gaps` ranges per epoch. | NFR-2, NFR-3, AC-08, AC-09 |
| 13. What may change on the PA1 side? (B3) | New read-only Store method and a new API route are allowed; no schema change, no writes; PA1 tests and demo export hash unchanged. | NFR-4, AC-14 |
| 14. How will the figure be checked? | Against the sender's send log (ground truth) on the seeded demo, also with a sender restart. | AC-13 |
| B1. “Same input”? | The database snapshot. Byte-identical JSON, no timestamps, independent of row order. | NFR-1, AC-10 |
