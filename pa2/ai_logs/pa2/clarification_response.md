<!-- Response of the clarification run, saved verbatim.
     Model: Claude Sonnet 5.5 (claude-sonnet-5-5), fresh agent with no project context, 2026-12-26.
     Input: clarification_prompt.md only. -->

## Ambiguities in the loss accounting draft (§2–4)

**Notation.** `e0: 0,1,3` means epoch 0, seq values listed in arrival order, one source. Where the window matters, I assume that with highest accepted seq H, anything with seq ≥ H−63 is still accepted. Please confirm that boundary.

### A. Ambiguities that change the numbers

**A1. When is a number "late" and when is it "lost"? (FR-3)**

Possible readings:
- **R1:** anything not stored right now is missing.
- **R2:** it is pending until it is more than 16 behind H (the reorder bound).
- **R3:** it is pending until it can no longer be accepted, that is, below H−63 or in an older epoch.

| Input | R1 | R2 | R3 |
|---|---|---|---|
| `e0: 0..9, 11..19` | 10 missing | 10 pending | 10 pending |
| `e0: 0,1, 3..40` | 2 missing | 2 missing | 2 pending |

- Under R2 and R3, FR-3 also needs a rule for the rate. For the first input, is it 0/19 (pending excluded) or 0/20 (pending counted as not lost)?
- If no more frames ever arrive, do pending numbers stay pending forever?
- "16 positions" also needs a definition: positions in the sent stream, in the arrival stream, or a difference in seq values.

**A2. A frame arrived but the receiver rejected it. Is it lost? (FR-3, FR-4)**

Possible readings: "lost" means never reached the receiver, or it means not present in the stored records.

- `e0: 0, 2; e1: 0; e0: 1`. Seq 1 is within the reorder bound but is rejected as TOO_OLD because epoch 1 has started. From stored records it is missing. From the channel's point of view it was only late, so FR-3 says not to report it.
- `e0: 0, 1, [2 with a corrupted signature], 3`. Is 2 "lost", or a separate category such as "rejected"?

The stated input (stored records only) cannot tell these cases apart. Either the definition is "not accepted", or the input must be extended.

**A3. Where does the expected range start and end? (FR-1)**

| Input | One reading | Other reading |
|---|---|---|
| `e0: 3,4,5` | from seq 0: 0,1,2 missing (50% loss) | from first stored: none missing (0%) |
| `e0: 0,1,2; e1: 0,1` (sender sent e0 up to 9) | no loss in e0 | e0 tail is "unknown" and the report says so |

- Frames after the last stored seq cannot be detected from (source, epoch, seq). Must the report state that the figure is only a lower bound?
- The first stored seq may also be above 0 because the receiver was started late or old records were deleted. Do those count as loss?

**A4. What does handling a new epoch "correctly" mean? (FR-4)**

Input: `e0: 0,1,2, 5..9; e1: 0..9`
- **Per epoch:** 3 and 4 are missing in e0; 2 of 20 lost.
- **Merged by seq per source:** epoch 1 fills the gap, so nothing is missing.
- **Latest epoch only:** nothing is missing.

Epochs that are absent entirely are a separate question. For `e1: 0..9; e3: 0..9`:
- One reading reports nothing about e2.
- Another reports "epoch 2 lost, size unknown".

Also, what is the first epoch number? If it is 0, then a first stored epoch of 2 implies that two epochs were missed.

**A5. What is the loss rate? (FR-2)**

Input: `e0: 0..19, 30..99` (10 of 100 missing); `e1: 0,1, 12..39` (10 of 40 missing)

| Reading | Result |
|---|---|
| Pooled over the source | 20/140 = 14.3% |
| Mean of the epoch rates | 17.5% |
| Current epoch only | 25% |
| Reported per epoch | 10% and 25% |

Also undefined:
- The denominator: expected (H+1) or received.
- The time scope: whole history, last N frames or a time interval.
- The unit and rounding.
- The value when nothing is expected.

**A6. What is "invalid input"? (FR-6)**

It could mean bad stored rows, bad API request parameters, or bad frames (which the PA1 receiver already handles).

| Input | One reading | Other reading |
|---|---|---|
| Rows `e0: 0, 1, -1, 3` | whole report fails | bad row is skipped and flagged; 2 is missing |
| API query for a source with no records | error | empty report, or 0% loss |

Is a very large but validly signed gap, such as `e0: 0, 1000000000000`, invalid or a real loss?

**A7. In what form are missing numbers reported? (FR-1, NFR-3)**

For `e0: 0, 1000000`:
- A flat list has 999,999 entries.
- A range form has one entry, `1–999999`.
- A truncated or paged list returns only part of them.

These are different API contracts with very different memory use.

**A8. Can the stored records contain duplicates?**

The receiver drops duplicates, but is that guaranteed across a receiver restart? For rows `e0: 0,1,1,3`:
- Computing (highest+1) − row count gives 0 missing.
- Using distinct seq values gives 2 missing.

### B. Ambiguities in the non-functional requirements

**B1. What is "the same input"? (NFR-1)**
- `e0: 0,1; e1: 0` stores e0 {0,1}.
- `e0: 0; e1: 0; e0: 1` stores e0 {0}.

The frames are the same but the stored records differ, so the reports may differ. Is "input" the database snapshot or the arrival stream? Must two reports be byte-identical, including ordering and any generation timestamp? If "pending" depends on elapsed time, the same records can give different reports.

**B2. "Fast enough" and "too much memory" cannot be tested (NFR-2, NFR-3).**
A 2 s report over 1,000 records and a 2 s report over 10 million both fit some reading. You need record count, number of sources and epochs, largest gap, a response time limit, a memory limit and the machine.

**B3. What counts as changing PA1 behaviour? (NFR-4)**
- Is adding an index, table or column to the receiver's database allowed?
- Is adding an API endpoint allowed?
- If a long report read delays a write, or makes it fail with "database is locked", is that a violation?
- May the module make the receiver record rejections (see A2)?

### C. Questions to resolve before implementation

1. When does a gap become final (A1), and are pending numbers listed separately?
2. Does "lost" mean never arrived or never accepted? Are corrupted and TOO_OLD frames separate categories?
3. Does the expected range start at 0 or at the first stored seq? How are undetectable tail loss and missing epochs shown?
4. What is the first epoch number? Are gaps reported per epoch, and is there also a per-source total?
5. What are the loss rate formula, denominator, aggregation, time scope, unit and empty-case value?
6. Are stored records ever deleted or duplicated, for example by retention, manual cleanup or receiver restart?
7. Is the report a snapshot taken while reception continues, or produced only after a run ends?
8. Does "each source" include configured sources with no records?
9. Which inputs does FR-6 cover, and what is the required response to each?
10. What format, ordering and size limit does the API report have (ranges or list, paging, filters)?
11. Are the reorder bound of 16 and W = 64 guarantees the module may rely on? What should happen if the channel exceeds them?
12. What are the measurable limits for NFR-2 and NFR-3?
13. What exactly may change on the PA1 side under NFR-4?
14. How will the loss figure be checked: against the sender's own log, or an injected loss pattern? This settles which definition of "lost" you need.

Settle questions 1, 2, 3 and 5 first, because every expected value in your tests depends on them.
