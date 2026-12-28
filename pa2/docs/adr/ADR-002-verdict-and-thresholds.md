# ADR-002: Verdict policy and thresholds of C7 Data Quality Analysis

Status: accepted (28.12.2026, specification v1.3). Supplements ADR-001; does not replace it.

## Context

The review against industry practice (28.12.2026) found that the numbers used by C7d were not
justified in writing. ISA-18.2 alarm rationalization requires a documented reason for every limit
([Siemens, ISA-18.2 white paper](https://support.industry.siemens.com/cs/attachments/109772836/WP_Alarm_Management_ISA_18.pdf)).
The C7 verdict is a **data quality assessment** (diagnostics), not an alarm: no operator action is
attached to it, so the ISA-18.2 alarm rules (deadband, delay, flood limits) are not applied, but the
rule "every threshold has a written reason" is. All values below are parameters of
`analyze_quality()`, echoed in every report (threat T9), so a plant can replace them.

## Decision: thresholds

| Parameter | Default | Reason | Analogue in practice |
|---|---|---|---|
| `window` | 64 | must equal the receiver's replay window, otherwise PENDING/LOST are wrong (T8) | RFC 4303 §3.4.3 default anti-replay window 64 |
| `max_gaps` | 100 (API 1…1000) | bounded output (NFR-3, T2); counts stay exact | — |
| `jump_alert` | 4 096 | a missing range longer than one demo run of a source (1 500) with margin is more likely a sender fault or forgery than channel loss | — (project choice) |
| `stale_after` | 100 receive units | the demo receives about 2 frames per record cycle; 100 units ≈ 50 missed record cycles of a source, far above the channel's longest reorder delay (16) and loss bursts in the demo; a real plant sets it per source from the send period | IEC 104 NT ("not topical in a given period"), OPC UA Uncertain_LastUsableValue, IEC 61850 oldData |
| `stuck_count` | 6 | the chance that 6 consecutive Gaussian values with 3 decimals are exactly equal is negligible; 6 values of one parameter are 18 records of its source in the demo (three signals per source), short enough to catch a frozen sensor quickly | QARTOD flat-line (window and tolerance) |
| `stuck_tolerance` | 0 (exact) | the demo values are raw, not historian-compressed; set > 0 for sensors with noise or coarse resolution | QARTOD flat-line tolerance |
| `max_findings` | 100 (API 1…1000) | bounded output (T11) | — |
| `limits` (min, max) | about mean ± 10 σ of the simulated signal | "physically impossible" for the demo: a Gaussian value outside ± 10 σ does not occur, so a value there is a fault | OPC UA InstrumentRange, QARTOD fail span |
| `limits` (suspect_min, suspect_max) | about mean ± 6 σ | "unusual but possible": P(\|z\| > 6) ≈ 2·10⁻⁹, i.e. no false finding in the 3 000 demo values (AC-20) | OPC UA EURange / Uncertain_EngineeringUnitsExceeded, QARTOD suspect span |
| `limits` (max_step) | about 6 σ of the difference of two consecutive values, **per sample period**; allowed change = max_step × number of periods since the reference (v1.3) | a change faster than the process can move; scaling by the gap keeps lost frames from looking like jumps | QARTOD rate of change (difference per elapsed time) |
| `degraded_loss` | 0.01 | 1 % of values lost already distorts averages and counts the operator sees | — (project choice) |
| `poor_loss` | 0.2 | with one value in five missing, trends of slow signals can no longer be followed | — (project choice) |
| `poor_violation` | 0.01 | more than 1 % implausible (or sensor-BAD) values means the source itself, not single readings, is faulty | NAMUR NE 107 "Failure" vs "Out of specification" |

## Decision: verdict policy

- **POOR** (not usable): stale, `LOSS_HIGH`, `IMPLAUSIBLE_HIGH`, `SENSOR_BAD_HIGH`.
- **DEGRADED** (usable with care): `LOSS`, `IMPLAUSIBLE`, `SUSPECT`, `SENSOR_BAD`, `MISSING_EPOCHS`,
  `SUSPICIOUS_GAP`.
- **GOOD**: none of these.

**Stale is POOR, stricter than OPC UA.** OPC UA reports a last value that stopped updating as
*Uncertain* (Uncertain_LastUsableValue) and uses Bad only when no value exists. We deviate on
purpose: over a data diode there is no heartbeat in PA1 and no way to ask the sender, so silence
cannot be told apart from a failed sender or a cut link; showing such data as "usable with care"
would hide a possible outage. When a signed heartbeat is added (future work), a silent but alive
source can be reported as DEGRADED.

**Suspect values give DEGRADED only.** They are possible values; they ask for attention, not for
discarding the source.

## Consequences

- Every number now has a reason and an analogue; a test (`test_ac29…`) fails if a parameter of the
  report is missing from this table.
- The verdict has no hysteresis: a source near 1 % loss can switch between GOOD and DEGRADED from
  one report to the next. Acceptable for on-request reports; if the verdict is ever turned into an
  alarm, ISA-18.2 deadband and delay are needed (future work).
- Thresholds fit the simulated signals; a real plant needs its own table per source and parameter.
