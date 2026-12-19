# Week 1 prompts for the development assistant (Claude Sonnet 5.5)

How to use:
- One chat for all of Week 1 is fine (incognito, outside this project).
- In the FIRST message attach `docs/requirements.md` and `docs/context.md`, then paste Prompt 1.
- Then go prompt by prompt. Start the timer when you send a prompt (T impl), stop it when the files
  are saved; then run pytest (T verif); then fix failures (T corr). One devlog row per prompt.
- Never attach or paste `eval_tests.py`. Never ask for `replay_window.py` to be implemented.

---

## Prompt 1 — C1 frame format and packer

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

## Prompt 2 — C2 channel simulation

Implement `src/owtel/channel_sim.py`: `ChannelSim(seed, drop, dup, reorder, reorder_depth, corrupt, forge, attacker_key)` with
`send(frame: bytes)` and `receive() -> bytes | None`, as in context.md §3. All randomness from `random.Random(seed)`, so the same seed
gives the same output stream. `corrupt` flips one random byte; `forge` creates a frame for a known source signed with `attacker_key`.
Keep a list `events` of what was done to each frame. Add a test that two instances with the same seed produce identical streams.

## Prompt 3 — C3 verifier

Implement `src/owtel/rx_verify.py`: a pure function `verify(data: bytes, keys: dict[str, Ed25519PublicKey]) -> Decision`
(`Decision(verdict, reason, frame_sha256, frame)`, verdict VERIFIED or QUARANTINE). Check order: decode → SHA-256 of payload →
known source → signature. Reasons as in requirements §3. No exception may leave the function. Tests for AC-01, AC-02, AC-10 in
`tests/proto/test_verify.py`.

## Prompt 4 — C4 storage

Implement `src/owtel/store.py`: `Store(path, run_id, quarantine_limit)` on SQLite with tables `records` (UNIQUE source, epoch, seq),
`conflicts`, `quarantine` (bounded, oldest removed), `decision_log`, and `apply(decision, received_at) -> str` returning FORWARD,
DUPLICATE, CONFLICT or QUARANTINE as in requirements §3; `stats()` per source, verdict and reason (quarantined frames counted under
"<source> (unverified)"); `records()` and `export_sha256()` (SHA-256 of the sorted CSV export). Tests for AC-03, AC-04, AC-05, AC-06.

## Prompt 5 — C5 API and demo run

1. `src/owtel/api.py`: `route(store, method, path) -> (status, json)` for `GET /records`, `GET /records/{source}/{epoch}/{seq}`,
   `GET /stats`; other methods → 405; `serve(store, host, port)` with `http.server`.
2. `src/owtel/run_demo.py`: CLI `--seed 42 --n 1500`; two sources BOILER-01 and TURBINE-01 with synthetic JSON telemetry; channel
   profile drop 0.05, dup 0.10, reorder 0.10 (depth 16), corrupt 0.05, forge 0.05; writes `runs/seed<seed>-n<n>.json` with seed,
   git commit, Python version, profile, verdict counters and export hash.
3. Tests for AC-07, AC-08, AC-09 (two runs with the same seed give identical counters and hash).

## Prompt 6 — Code Review (second approach)

Review the attached `rx_verify.py` and `store.py` against requirements §3–4 and AC-01…AC-10. List concrete defects (file, line,
why it is wrong, which AC it breaks) and propose minimal fixes. Do not rewrite the files.
