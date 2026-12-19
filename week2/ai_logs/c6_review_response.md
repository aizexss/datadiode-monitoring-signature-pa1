# Code Review — response of Claude Sonnet 5.5 (prompt 6, sent 2026-12-19 16:25, finished ~16:27)

Saved verbatim. Prompt: `ai_logs/prompts_week1.md`, Prompt 6 (file `prompt_6_code_review.md` attached with one line of instruction).
The prompt was sent in the same chat as prompts 1–5, so the model reviewed its own earlier code (it says so below).

---

I found one defect that breaks an AC, in `rx_verify.py`. `store.py` has no AC-breaking defect, but it has a few edge cases and spec gaps, listed afterwards. Line numbers are counted from the listings you pasted and may be off by one. I only read the code and ran nothing. I wrote both files earlier in this conversation, so treat this as a second look at my own work.

## Defects

### D1. `rx_verify.py` line 34: an exception can leave `verify()` (AC-10)

The line `raw = bytes(data) if isinstance(...) else b""` runs before the `try` on line 37. A `memoryview` that has been released passes the `isinstance` check, but `bytes(data)` raises `ValueError`. AC-10 says no exception leaves the verifier.

Line 39 has a smaller problem. It decodes `data`, while the hash on line 35 is taken from `raw`. If the caller hands in a mutable `bytearray` that changes between the two reads, the logged `frame_sha256` can describe different bytes than the ones decoded (AC-05). Decoding `raw` removes that. Behaviour is otherwise unchanged, because for non-bytes input `raw` is `b""`, which decodes to MALFORMED just as before.

```diff
--- a/src/owtel/rx_verify.py
+++ b/src/owtel/rx_verify.py
@@ -31,9 +31,12 @@
 
 def verify(data: bytes, keys: Mapping[str, Ed25519PublicKey]) -> Decision:
     """Verify received bytes. Never raises."""
-    raw = bytes(data) if isinstance(data, (bytes, bytearray, memoryview)) else b""
+    try:
+        raw = bytes(data) if isinstance(data, (bytes, bytearray, memoryview)) else b""
+    except Exception:            # e.g. a released memoryview
+        raw = b""
     digest = hashlib.sha256(raw).hexdigest()
     frame: Frame | None = None
     try:
         try:
-            frame = decode(data)
+            frame = decode(raw)  # decode the same bytes that were hashed
```

Test to add to `tests/proto/test_verify.py`:

```python
def test_ac10_released_memoryview(pub):
    mv = memoryview(b"abc")
    mv.release()
    d = verify(mv, pub)
    assert (d.verdict, d.reason) == ("QUARANTINE", "MALFORMED")
```

## Result per acceptance criterion

| AC | Result |
|---|---|
| AC-01 | No defect. The hash check runs before the signature check, and `records` is untouched on quarantine. |
| AC-02 | No defect. |
| AC-03 | No defect. `UNIQUE` plus the exact lookup give one row, and the duplicate counter comes from `decision_log`. |
| AC-04 | No defect for the stated scenario. See observation 1. |
| AC-05 | No defect for normal operation. `apply` writes exactly one log entry per call, in the same transaction as any other change. See observation 5. |
| AC-06 | No defect. |
| AC-07 | No defect. The totals come from `decision_log` of the run. See observation 2. |
| AC-08 | No defect. Only VERIFIED frames reach `records`. |
| AC-09 | No defect. The export is sorted, `run_id` is left out, and `received_at` is the deterministic receive counter. |
| AC-10 | D1 above. Every other listed case is handled in `frame.py` and passed through correctly. |

## Observations without a diff

These are spec decisions or hardening, not clear violations, so I did not write fixes.

1. **Repeated conflicting frame (`store.py` lines 169–176, AC-04).** If a channel duplicates a conflicting frame, `conflicts` gets two identical rows and `/stats` shows 2 CONFLICT verdicts. AC-04 only covers a single delivery, and the spec has no verdict for "repeat of an already rejected version". You need to decide what the count should mean before this can be fixed.
2. **Unbounded `/stats` size (`store.py` lines 140–141, AC-07).** Every distinct SOURCE_ID an attacker sends creates a new `"{source} (unverified)"` label. The quarantine table is bounded, but `decision_log` and the `/stats` response grow with the number of distinct names. This is a resource-exhaustion risk. A cap, with an overflow label like `"(other, unverified)"`, would fix it, but it changes what `/stats` reports.
3. **Interface mismatch in the docs.** Requirements §4 says `apply(decision, frame)`, while `context.md` §3 and the code use `apply(decision, received_at)`. The code follows `context.md`, so the requirements table should be corrected.
4. **Version check before length check (`frame.py`, AC-10).** A 3-byte input with the right MAGIC and VER 2 returns UNSUPPORTED_VERSION. AC-10 says input shorter than the header is MALFORMED. This is my choice from the first answer, and it is ambiguous in the spec. A withheld evaluation test could expect either result.
5. **`apply` can raise before logging.**
   - **When:** with an out-of-range `received_at`, or an epoch of 2^63 or more passed in directly, SQLite raises `OverflowError`. With two `Store` objects on one file, the check-then-insert race can raise `IntegrityError`.
   - **Effect:** no log entry is written, so AC-05 would break.
   - **Reachability:** neither case happens in the documented single-process use. The API limits epoch to below 2^32.
6. **The catch-all in `verify` (`rx_verify.py` lines 56–57).** Any internal error becomes MALFORMED. A misconfigured `keys` argument, such as `None`, would therefore quarantine every frame as MALFORMED without any signal. Likewise a broken key object turns into BAD_SIGNATURE at lines 52–53. Both follow the spec but can hide configuration bugs.
7. **`Store` trusts the `Decision` it is given.** Anyone can construct `Decision("VERIFIED", None, ..., frame)` and `apply` will write it to `records`. The rule "only verified frames change `records`" holds only because callers go through `verify`.

Apart from the AC-10 edge in D1, I found nothing in these two files that would make AC-01…AC-10 fail.
