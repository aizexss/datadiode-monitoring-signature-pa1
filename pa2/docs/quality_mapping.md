# C7 quality codes mapped to industry practice (specification v1.3)

Our codes are the project's own names; this table shows that each corresponds to an established
concept. Sources: OPC UA [Part 4 §7.38](https://reference.opcfoundation.org/Core/Part4/v105/docs/7.38),
[Part 8 §7.3](https://reference.opcfoundation.org/specs/OPC-10000-8/7.3) and
[§5.3.2](https://reference.opcfoundation.org/specs/OPC-10000-8/5.3.2); IEC 60870-5-104 quality
descriptor ([WinCC OA](https://www.winccoa.com/documentation/WinCCOA/latest/en_US/Treiber_IEC/iec_quality.html),
[Beckhoff](https://infosys.beckhoff.com/content/1033/tf6500_tc3_iec60870_5_10x/983977995.html));
IEC 61850-7-2 quality ([UCAIug excerpt](https://redmine.ucaiug.org/attachments/download/3278/61850-7-2%20pp45-47%20qualityFlags.pdf));
QARTOD ([ioos_qc](https://ioos.github.io/ioos_qc/_modules/ioos_qc/qartod.html));
ISO/IEC 25012 ([iso25000.com](https://iso25000.com/en/iso-25000-standards/iso-25012)).
Normative IEC texts are paywalled; the mapping relies on these official excerpts and vendor documentation.

## Findings (per value)

| Our code | OPC UA StatusCode | IEC 60870-5-104 | IEC 61850 quality | QARTOD flag | ISO/IEC 25012 |
|---|---|---|---|---|---|
| `OUT_OF_RANGE` | Bad (outside InstrumentRange) | IV / OV | invalid, outOfRange | FAIL (gross range, fail span) | accuracy |
| `SUSPECT_RANGE` | Uncertain_EngineeringUnitsExceeded (outside EURange) | — | questionable, outOfRange | SUSPECT (gross range, suspect span) | accuracy, credibility |
| `STEP` | Uncertain | — | questionable, inconsistent | SUSPECT (rate of change) | accuracy |
| `STUCK` | Uncertain (no direct code) | — | questionable | SUSPECT / FAIL (flat line) | accuracy, credibility |
| `UNPARSEABLE` | Bad (no equivalent: types are fixed in OPC UA) | — | invalid | FAIL | syntactic accuracy |
| `SENSOR_BAD` | Bad_SensorFailure (sensor-reported) | IV | invalid, failure | FAIL | credibility |

## Reasons (per source)

| Our code | OPC UA | IEC 60870-5-104 | IEC 61850 | QARTOD | ISO/IEC 25012 |
|---|---|---|---|---|---|
| `STALE` | Uncertain_LastUsableValue (we escalate to POOR, see ADR-002) | NT | oldData | MISSING | currentness |
| `LOSS_HIGH`, `LOSS` | Bad_NoCommunication for the missing values | — | — | MISSING | completeness |
| `IMPLAUSIBLE_HIGH`, `IMPLAUSIBLE` | share of Bad / Uncertain values | — | — | share of FAIL / SUSPECT | accuracy |
| `SUSPECT` | share of Uncertain_EngineeringUnitsExceeded | — | questionable | share of SUSPECT | credibility |
| `SENSOR_BAD_HIGH`, `SENSOR_BAD` | share of Bad_SensorFailure | share of IV | share of failure | share of FAIL | credibility |
| `MISSING_EPOCHS` | — | — | — | MISSING | completeness |
| `SUSPICIOUS_GAP` | — | — | — | — | consistency |

## Verdict

| Our verdict | OPC UA severity | NAMUR NE 107 status |
|---|---|---|
| GOOD | Good | (no signal) |
| DEGRADED | Uncertain | Out of specification / Maintenance required |
| POOR | Bad | Failure |

Not covered (future work): substituted and test flags (IEC 104 SB, IEC 61850 substituted/test),
blocked (BL), spike, drift and cross-parameter consistency checks (ISO/IEC 25012 consistency).
