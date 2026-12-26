# Threat model of C7 Gap Accounting

Based on the architecture diagram [`img/fig_architecture.svg`](img/fig_architecture.svg) and
[`architecture.md`](architecture.md). Method: trace each data flow that crosses a trust boundary
or enters a C7 component, and ask how a wrong, forged or oversized input changes the gap report
(STRIDE categories in brackets).

**Trust boundaries.**
- **TB1**: one-way channel → C3 Verifier. Raw UDP bytes are untrusted: they may be lost, duplicated,
  reordered, corrupted or forged. After C3 (hash + Ed25519) and C4/C6, a stored record is
  authentic and accepted.
- **TB2**: operator network → C7c `/gaps` route. HTTP requests and their query strings are untrusted.
- Inside the receiver host the database is trusted for availability, but its rows are still
  validated by C7b, because the file can be damaged or edited outside the receiver (T5).

| ID | Threat | Affected component | Possible consequence | Security control | Verification |
|---|---|---|---|---|---|
| T1 | A forged or corrupted frame carries a huge seq (e.g. 2^64 − 1) or a foreign source id [Spoofing, Tampering] | C7a GapReader (its input) | A false gap of ~2^64 values: false LOST alarm, wrong loss ratio, operator starts a needless recovery | C7a reads only `records` (written only for VERIFIED + accepted frames) and `TOO_OLD` entries whose label equals the verified source id; quarantined frames are never used (FR-6) | `test_t1_only_authenticated_identifiers_are_used`: 10 genuine frames + 1 frame with seq 2^64 − 1 signed with the attacker key → frame quarantined, report `highest_seq` 9, no gaps. AC-13: report equals the send-log truth on a run with 5 % forged frames |
| T2 | Many small gaps or one enormous gap (by loss pattern or by an authentic sender fault) [Denial of service] | C7b GapAnalyzer, C7c route | Memory/CPU exhaustion if gaps are enumerated; a response of millions of entries | Gaps are computed as ranges, never enumerated; at most `max_gaps` (≤ 1000) ranges per epoch; exact counts kept; gaps larger than `jump_alert` flagged `suspicious` (FR-7, FR-8) | AC-08: one 2^64-wide gap in < 1 s; AC-09: 2 000 gaps → 100 listed, `gaps_truncated`; `test_t2_large_response_is_bounded` |
| T3 | Malformed query: `max_gaps=10^9`, negative, repeated parameters, unusual `source` text [Tampering, DoS] | C7c `/gaps` route | Oversized response, exception, or a query built from user text | `max_gaps` must match `[0-9]{1,4}` and lie in 1…1000; each parameter at most once; `source` is only compared as a string to report keys, never put into SQL (C7a uses constant SQL) | AC-12: `max_gaps=0`, `abc`, `1001`, `-1`, repeated → 400; unknown source → 404; POST → 405 |
| T4 | A defect or compromise in the report path writes to or locks the receiver database [Tampering] | C7a GapReader | Records deleted or changed; receiver loses data that cannot be resent over a diode | C7a opens SQLite with `mode=ro` (URI) and runs only `SELECT`; one read transaction, closed after use (NFR-4) | `test_t4_reader_cannot_write`: `DELETE` on the reader's connection raises `OperationalError`; AC-14: database file SHA-256 unchanged after a report |
| T5 | Database rows damaged or edited outside the receiver (seq as text, out-of-range epoch) [Tampering] | C7b GapAnalyzer | Wrong report, or a crash that hides real losses | Every row is validated (FR-9); on the first invalid row C7b raises `GapInputError` and the API returns 500 «invalid stored record» — fail closed, no partial report | AC-11 (9 invalid row kinds, 5 invalid parameters); `test_t5_tampered_row_fails_closed` |
| T6 | Captured authentic frames of an older epoch are replayed to «fill» gaps [Spoofing, Repudiation] | C6 ReplayWindow (PA1), C7b | Gaps disappear from the report although the data never arrived in time; loss is hidden | C6 rejects older epochs and seq ≤ H − W as `TOO_OLD` (not stored); C7b counts such frames as `too_old_arrivals` and keeps the seq LOST; all gaps of older epochs are final (FR-2, FR-6) | AC-05, AC-07; `test_ac13_restart_epochs_and_too_old`: restart run, 1 TOO_OLD frame counted, old epoch has only LOST gaps |
| T7 | Anyone on the network reads the gap report [Information disclosure] | API server (`make_server`) | Loss patterns reveal plant operation and channel weaknesses to an attacker | Server binds to 127.0.0.1 by default; read-only GET; no write routes | `test_t7_server_binds_loopback_by_default` |

**Residual risks (accepted).**
- No authentication on the API: protection relies on the loopback default and host access control.
- A plausible but false edit of the database (a valid row inserted by someone with file access) is
  not detected; this would need signed records or a hash chain over the database (future work).
- Tail loss and lost epochs are not measured (FR-4, FR-5); an attacker who suppresses the last
  frames of a stream is not detected by C7.

**Control used in PA5:** T1 — «only authenticated identifiers enter gap accounting», verified by
`test_t1_only_authenticated_identifiers_are_used` and AC-13.
