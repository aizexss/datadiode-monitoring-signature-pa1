# Threat model of C7 Data Quality Analysis (gap accounting + quality, v1.3)

Based on the architecture diagram [`img/fig_architecture.svg`](img/fig_architecture.svg) and
[`architecture.md`](architecture.md). Method: trace each data flow that crosses a trust boundary
or enters a C7 component, and ask how a wrong, forged or oversized input changes the gap report
(STRIDE categories in brackets).

**Trust boundaries.**
- **TB1**: one-way channel → C3 Verifier. Raw frame bytes are untrusted: they may be lost, duplicated,
  reordered, corrupted or forged. After C3 (hash + Ed25519) and C4/C6, a stored record is
  authentic and accepted.
- **TB2**: operator network → C7c `/gaps` route. HTTP requests and their query strings are untrusted.
- Inside the receiver host the database is trusted for availability, but its rows are still
  validated by C7b, because the file can be damaged or edited outside the receiver (T5).

| ID | Threat | Affected component | Possible consequence | Security control | Verification |
|---|---|---|---|---|---|
| T1 | A forged or corrupted frame carries a huge seq (e.g. 2^64 − 1) or a foreign source id [Spoofing, Tampering] | C7a GapReader (its input) | A false gap of ~2^64 values: false LOST alarm, wrong loss ratio, operator starts a needless recovery | C7a reads only `records` (written only for VERIFIED + accepted frames) and `TOO_OLD` entries whose label equals the verified source id; quarantined frames are never used (FR-6) | `test_t1_only_authenticated_identifiers_are_used`: 10 genuine frames + 1 frame with seq 2^64 − 1 signed with the attacker key → quarantined, report `highest_seq` 9, no gaps. `test_t1_unverified_too_old_label_is_ignored`: TOO_OLD rows labelled `S (unverified)` or another source are not read; only the verified label is (this test fails if the reader filter is removed). AC-13 on a run with 5 % forged frames |
| T2 | Many small gaps or one enormous gap (by loss pattern or by an authentic sender fault) [Denial of service] | C7b GapAnalyzer, C7c route | Memory/CPU exhaustion if gaps are enumerated; a response of millions of entries | Gaps are computed as ranges, never enumerated; at most `max_gaps` (≤ 1000) ranges per epoch; exact counts kept; gaps larger than `jump_alert` flagged `suspicious` (FR-7, FR-8) | AC-08: one 2^64-wide gap in < 1 s; AC-09: 2 000 gaps → 100 listed, `gaps_truncated`; `test_t2_large_response_is_bounded` |
| T3 | Malformed query: `max_gaps=10^9`, negative, repeated parameters, unusual `source` text [Tampering, DoS] | C7c `/gaps` route | Oversized response, exception, or a query built from user text | `max_gaps` must match `[0-9]{1,4}` and lie in 1…1000; each parameter at most once; `source` is only compared as a string to report keys, never put into SQL (C7a uses constant SQL) | AC-12: `max_gaps=0`, `abc`, `1001`, `-1`, repeated → 400; unknown source → 404; POST → 405. `test_t3_unusual_source_text_is_harmless`: SQL-like, NUL and 5 000-character `source` → 404, database file unchanged |
| T4 | A defect or compromise in the report path writes to or locks the receiver database [Tampering] | C7a GapReader | Records deleted or changed; receiver loses data that cannot be resent over a diode | C7a opens SQLite with `mode=ro` (URI) and runs only `SELECT`; one read transaction, closed after use (NFR-4) | `test_t4_reader_cannot_write`: `DELETE` on the reader's connection raises `OperationalError`; AC-14: database file SHA-256 unchanged after a report |
| T5 | Database rows damaged or edited outside the receiver (seq as text, out-of-range epoch) [Tampering] | C7b GapAnalyzer | Wrong report, or a crash that hides real losses | Every row is validated (FR-9); on the first invalid row C7b raises `GapInputError` and the API returns 500 “invalid stored record” — fail closed, no partial report | AC-11 (5 row cases and W = 0; in `tests/pa2` 9 row kinds and 5 parameters); AC-12 tampered database → 500; `test_t5_tampered_row_fails_closed` |
| T6 | Captured authentic frames of an older epoch are replayed to “fill” gaps [Spoofing, Repudiation] | C6 ReplayWindow (PA1), C7b | Gaps disappear from the report although the data never arrived in time; loss is hidden | C6 rejects older epochs and seq ≤ H − W as `TOO_OLD` (not stored); C7b counts such frames as `too_old_arrivals` and keeps the seq LOST; all gaps of older epochs are final (FR-2, FR-6) | `test_t6_injected_replay_of_older_epoch_does_not_fill_gap`: authentic frame (epoch 1, seq 2) withheld, replayed after epoch 2 started → QUARANTINE/TOO_OLD, report keeps `[2,2]` LOST, `too_old_arrivals` 1; AC-05, AC-07; restart run (1 TOO_OLD counted) |
| T7 | Anyone on the network reads the gap report [Information disclosure] | API server (`make_server`) | Loss patterns reveal plant operation and channel weaknesses to an attacker | Server binds to 127.0.0.1 by default; read-only GET; no write routes | `test_t7_server_binds_loopback_by_default` |
| T8 | W used by C7 differs from the receiver's replay window (misconfiguration) [Tampering] | C7c route → C7b | Wrong PENDING/LOST states: real losses shown as pending, or pending frames declared lost | W is an explicit server setting (`make_server(..., gap_window=W)`), else the store's window, else the project value 64; W is echoed in every report so the operator can see it | `test_t8_window_is_explicit_and_echoed`: W 64 and 8 are echoed, and W 8 gives fewer PENDING values on the demo database |
| T9 | Wrong or tampered limits table or thresholds (misconfiguration) [Tampering] | C7d QualityAnalyzer | Real faults hidden (limits too wide) or false alarms (too narrow); a misleading verdict | Limits and thresholds are parameters with documented defaults and a written reason for each (ADR-002), validated (`min ≤ suspect_min ≤ suspect_max ≤ max`, `step > 0`, `stuck_tolerance ≥ 0`, thresholds in [0, 1]) and echoed in every report | `test_t9_limits_and_thresholds_are_echoed`, AC-26 (invalid suspect range), AC-29 |
| T10 | A faulty or captured sender writes fresh-looking timestamps into its data to hide that it stopped or lags [Spoofing] | C7d freshness | A silent source looks alive | Freshness uses only the receiver's `received_at`; times inside the payload or the frame are ignored (FR-12) | `test_t10_freshness_ignores_sender_timestamps` |
| T11 | Many implausible values (sensor failure or flood of bad but authentic data) [Denial of service] | C7d, C7c `/quality` | Oversized response | At most `max_findings` (≤ 1 000) findings per source, exact `findings_total`, `findings_truncated` | `test_t11_findings_are_bounded`, AC-21 |
| T12 | A sender or gateway marks wrong values `GOOD` (fault or compromise), or marks good values `BAD` to hide them [Spoofing, Tampering] | C7d plausibility | A wrong value trusted because of its flag; or real data hidden as “bad sensor” | The flag never switches checks off: `GOOD`/`UNCERTAIN` values are still range-, step- and stuck-checked; `BAD` values are reported as `SENSOR_BAD` and counted in the verdict, so hiding data becomes visible; an unknown flag is `UNPARSEABLE` (FR-16) | `test_t12_good_flag_does_not_hide_a_wrong_value`; AC-23 (b), (c) |
| T13 | Forged frames claim a real source id; counting rejected frames per claimed source would let an attacker blame or flood a source in the report [Spoofing] | C7a, C7d `rejected_frames` (FR-18) | False picture of which sensor or sender is attacked or faulty | Rejected frames are counted only by verdict and reason, never per source (`attributed_to_sources: false`) | `test_ac27_rejected_frames_summary`, AC-27 |

**Residual risks (accepted).**
- No authentication on the API: protection relies on the loopback default and host access control.
- T2 bounds ranges per epoch; a source with very many epochs still gives a long response, and parallel full-scan requests on the threaded server are not rate-limited.
- A plausible but false edit of the database (a valid row inserted by someone with file access) is
  not detected; this would need signed records or a hash chain over the database (future work).
- Tail loss and lost epochs are not measured (FR-4, FR-5). Since v1.1 a source whose frames are
  suppressed becomes stale (FR-12), but only after `stale_after`; suppression of a few last frames
  is still not detected.
- An authentic sender that sends wrong but plausible values (inside the limits, no jump, not
  frozen) is not detected: plausibility checks only physical limits, not the meaning of the data.

**Control used in PA5:** T1 — “only authenticated identifiers enter gap accounting”, verified by
`test_t1_only_authenticated_identifiers_are_used` and AC-13.
