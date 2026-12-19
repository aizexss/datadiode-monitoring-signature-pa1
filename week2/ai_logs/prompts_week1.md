# Week 1 prompts sent to the development assistant (Claude Sonnet 5.5)

All prompts were sent in one incognito chat with Claude Sonnet 5.5 on 2026-12-19, in this order.
The first message had `docs/requirements.md` and `docs/context.md` attached; no other files were attached.
`eval_tests.py` was never attached or pasted. The texts below are exactly what was sent.
Prompts 2–5 differ slightly from the planned versions (written before the work): they refer to the
model's own earlier files, and prompt 4 adds the AC-01/AC-02 checks that the model deferred in C3.
Responses are saved verbatim in `ai_logs/c1_response.md` … `ai_logs/c5_response.md`, `ai_logs/c4b_response.md` and `ai_logs/c6_review_response.md`.

## Prompt 1 — C1 frame format and packer

Sent 15:20 with `requirements.md` and `context.md` attached. Response: `c1_response.md`.

````text
You are helping me build a Python 3.11+ research prototype. The attached `requirements.md`
(Task 1) and `context.md` are the specification; follow them exactly.

Implement:
1. `src/owtel/frame.py`: the frame layout of requirements §3 (big-endian), `build_unsigned(source, epoch, seq, ts_ms, payload) -> bytes`,
   `decode(data) -> Frame` (dataclass with all fields), `FrameError(reason)` with reasons MALFORMED and UNSUPPORTED_VERSION. `decode` must
   never raise anything except `FrameError`.
2. `src/owtel/tx.py`: `Packer(keys, epochs, clock)` with `pack(source, payload) -> bytes` (adds SHA-256 of payload, signs everything from
   MAGIC to the end of PAYLOAD with Ed25519, increments SEQ per source) and `send_log` (source, epoch, seq, payload SHA-256); `restart()`
   increments the epoch.
3. `tests/proto/test_frame_tx.py`: pytest tests for AC-10 (all malformed cases) and a round trip pack → decode.

Use only `cryptography` and the standard library. Do not touch `replay_window.py`. Give each file in full.
````

## Prompt 2 — C2 channel simulation

Sent 15:32. Response: `c2_response.md`.

````text
Implement src/owtel/channel_sim.py: ChannelSim(seed, drop, dup, reorder, reorder_depth,
corrupt, forge, attacker_key) with send(frame: bytes) and receive() -> bytes | None, as in
context.md §3. All randomness from random.Random(seed), so the same seed gives the same
output stream. corrupt flips one random byte; forge creates a frame for a known source
signed with attacker_key. Keep a list events of what was done to each frame. Add
tests/proto/test_channel_sim.py with a test that two instances with the same seed produce
identical streams. Give each file in full.
````

## Prompt 3 — C3 verifier

Sent 15:37. Response: `c3_response.md`.

````text
Implement src/owtel/rx_verify.py: a pure function verify(data: bytes, keys: dict[str,
Ed25519PublicKey]) -> Decision (Decision(verdict, reason, frame_sha256, frame), verdict
VERIFIED or QUARANTINE). Check order: decode -> SHA-256 of payload -> known source ->
signature. Reasons as in requirements §3. No exception may leave the function. Tests for
AC-01, AC-02, AC-10 in tests/proto/test_verify.py. Use the existing frame.py and tx.py
from your previous answers. Give each file in full.
````

## Prompt 4 — C4 storage (adjusted)

Sent 15:40. Response: `c4_response.md` (1 test failed: AC-05).

````text
Implement src/owtel/store.py: Store(path, run_id, quarantine_limit) on SQLite with tables
records (UNIQUE source, epoch, seq), conflicts, quarantine (bounded, oldest removed),
decision_log, and apply(decision, received_at) -> str taking the Decision from your
rx_verify.py and returning FORWARD, DUPLICATE, CONFLICT or QUARANTINE as in requirements §3;
stats() per source, verdict and reason (quarantined frames counted under the label
"{source} (unverified)"); records() and export_sha256() (SHA-256 of the sorted CSV export
of records). Tests in tests/proto/test_store.py for AC-03, AC-04 (without the /stats part,
the API comes next), AC-05, AC-06, and the "records unchanged, row count delta = 0" part
of AC-01 and AC-02 that you deferred. Use your existing frame.py, tx.py and rx_verify.py.
Give each file in full.
````

## Prompt 4b — C4 fix

Sent 15:50 after pytest showed 1 failed, 115 passed, 6 xfailed. Response: `c4b_response.md`.

````text
Running pytest on your C4 files gives: 1 failed, 115 passed, 6 xfailed.

```
FAILED tests/proto/test_store.py::test_ac05_one_log_entry_per_received_frame
>   assert None not in (e["source"], e["epoch"], e["seq"])
E   AssertionError: assert None not in ('BOILER-01', 1, None)
```

The failing entry is QUARANTINE / BAD_SIGNATURE at received_at 46 of the seed-42 stream. The channel flipped a bit in SEQ, so SEQ became >= 2^63, and `_sql_int` stored seq as NULL. AC-05 requires the frame ID for every decodable frame, and R1 allows 0 <= seq < 2^64. So the store has to keep the full seq.

Fix `store.py` so that `decision_log` and `quarantine` keep the full seq of any decodable frame, and so that a verified frame with seq >= 2^63 is not turned into MALFORMED. Keep the change small. Do not weaken `test_ac05_one_log_entry_per_received_frame`. If another test relied on seq being NULL, update it and say which one. Add one unit test with seq = 2^64 - 1.

Reply with the changed files in full.
````

## Prompt 5 — C5 API and demo run

Sent 15:54. Response: `c5_response.md`.

````text
Next component: C5 API and the demo run. Use the modules you already wrote (frame.py, tx.py, channel_sim.py, rx_verify.py, store.py) without changing them.

1. `src/owtel/api.py`
   - `route(store, method, path) -> (status, body_dict)` for `GET /records`, `GET /records/{source}/{epoch}/{seq}` and `GET /stats`.
   - Other methods on these paths → 405; unknown paths → 404; a record that does not exist → 404; a bad epoch or seq in the path → 400.
   - JSON only: payload as text if it is valid UTF-8, otherwise hex; seq as a full unsigned integer.
   - `serve(store, host, port)` with `http.server` (read-only, no writes through the API).

2. `src/owtel/run_demo.py`, CLI: `python -m owtel.run_demo --seed 42 --n 1500 --db runs/demo.db`
   - Two sources, BOILER-01 and TURBINE-01, n records each, synthetic JSON telemetry (component, parameter, value, unit), values from the seed.
   - Channel profile from requirements §4: drop 0.05, dup 0.10, reorder 0.10 (depth 16), corrupt 0.05, forge 0.05.
   - Keys derived deterministically from the seed. Deterministic clock: received_at is the receive counter.
   - Pipeline: Packer → ChannelSim → verify → Store.apply.
   - Writes `runs/seed<seed>-n<n>.json` with: run_id, seed, n, git commit (`git rev-parse HEAD`, or "unknown"), Python version, channel profile, `stats()` verdict counters, number of received frames, `export_sha256()`.
   - Prints a short summary.

3. `tests/proto/test_api_demo.py` with tests for:
   - AC-07: after a seeded run, `GET /stats` totals equal the number of `decision_log` entries.
   - AC-08: no row in `records` whose (ID, payload SHA-256) is absent from the TX send log.
   - AC-09: two runs with the same seed and configuration give identical counters and export hash; a different seed gives a different hash.
   - 405 / 404 / 400 cases and one record lookup.
   - Use a smaller n in tests so they run fast. Use `tmp_path` for databases and run logs.

Reply with the full files.
````

## Prompt 6 — Code Review of C3 and C4 (second approach)

Sent 16:25 in the same chat as prompts 1–5. The text below was at the top of the attached file `prompt_6_code_review.md`; the rest of that file held the full texts of `docs/requirements.md`, `docs/context.md`, `src/owtel/frame.py`, `src/owtel/rx_verify.py` and `src/owtel/store.py` at commit `8f568f7`. Message typed with the attachment: `Do the code review task described at the top of the attached file.` Response: `c6_review_response.md`.

````text
Code review task (Python 3.11+ research prototype).

The attached specification is `requirements.md` (Task 1) and `context.md`. Under review are `rx_verify.py` (C3 verifier) and `store.py` (C4 SQLite storage). `frame.py` is given only as context.

Review `rx_verify.py` and `store.py` against requirements §3–4 and AC-01…AC-10. List concrete defects: file, line, why it is wrong, which AC it breaks. For each defect propose a minimal fix as a unified diff. Do not rewrite the files. If you find no defect for an AC, say so. Do not implement or review `replay_window.py` (C6).
````
