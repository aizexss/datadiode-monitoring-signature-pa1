# Project context (for the AI assistant)

This file is the project context given to the AI assistant during development
(Task 2) and in Experiment B. Experiment A receives only Section 5 of
`docs/requirements.md` and the task text.

## 1. Purpose
Receiver-side verification of telemetry arriving over a one-way channel:
integrity (SHA-256), authenticity (Ed25519), duplicate and conflict detection
by frame ID, with every decision logged. Telemetry sources are simulated
components of a CHP plant (`BOILER-01`, `TURBINE-01`). Data are synthetic.

## 2. Structure (inside `week1/`)
```
src/owtel/
  frame.py         # frame format: build_unsigned(), decode() -> Frame, FrameError
  tx.py            # C1 Packer.pack(source, payload) -> bytes; send_log
  channel_sim.py   # C2 ChannelSim(seed, ...).send(bytes) / receive() -> bytes | None
  rx_verify.py     # C3 verify(data, keys) -> Decision (pure)
  store.py         # C4 Store.apply(decision, received_at) -> final verdict
  api.py           # C5 route(store, method, path) -> (status, json); serve()
  replay_window.py # C6 ReplayWindow — interface only until Week 2
  run_demo.py      # seeded end-to-end run -> runs/<run_id>.json
tests/proto/       # prototype tests (AC-01…AC-10, API)
tests/dev/         # DT-1…DT-6 for ReplayWindow
docs/              # requirements, context, development log
```

## 3. Interfaces
| Component | Interface | Notes |
|---|---|---|
| frame | `build_unsigned(source, epoch, seq, ts_ms, payload) -> bytes`, `decode(data) -> Frame` | `decode` raises only `FrameError(reason)` |
| C1 | `Packer(keys, epochs, clock).pack(source, payload) -> bytes` | appends to `send_log` |
| C2 | `ChannelSim(seed, drop, dup, reorder, reorder_depth, corrupt, forge, attacker_key)` | deterministic by seed |
| C3 | `verify(data: bytes, keys: dict[str, Ed25519PublicKey]) -> Decision` | `Decision(verdict, reason, frame_sha256, frame)`; verdict `VERIFIED` or `QUARANTINE` |
| C4 | `Store(path, run_id, quarantine_limit).apply(decision, received_at) -> str` | returns FORWARD / DUPLICATE / CONFLICT / QUARANTINE |
| C5 | `route(store, method, path)` | GET only; other methods → 405 |
| C6 | `ReplayWindow(size)`: `check`, `mark`, `save`, `load`, `from_records`, `state_size_bytes` | rules R1–R10, requirements §5 |

## 4. Data formats
Frame layout, decision table, storage tables: `docs/requirements.md` §3.

## 5. Dependencies
Python 3.11+, `cryptography` (Ed25519), `pytest`. Standard library: `sqlite3`,
`hashlib`, `http.server`, `json`, `random`.

## 6. Conventions
- Core functions are pure and tested without network or disk.
- `records` is the source of truth; only verified frames change it.
- Every run is reproducible from seed + commit (`runs/*.json`).
