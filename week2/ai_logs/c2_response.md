# C2 — response of Claude Sonnet 5.5 (prompt 2, sent 2026-12-19 15:32, finished 15:34)

Saved verbatim. Prompt: `ai_logs/prompts_week1.md`, Prompt 2 (same chat as C1).

---

Both files are below. I haven't run them, since this conversation has no shell.

* Draw order: each `send()` draws drop, corrupt, dup and forge first, in that fixed order, so a given seed always consumes randomness the same way. Reorder draws (one per delivered copy) and the forged payload value come after those.
* Drop: a dropped frame produces no copies, but a forged frame can still be injected for it, because forgery is independent of what happens to the legitimate frame.
* Corrupt: it flips one random byte to a different value (XOR with 1..255), so the byte always changes. It applies to the primary copy only. A duplicate is a byte-identical copy of the original frame, which keeps AC-03 well defined.
* Reorder: each delivered copy is delayed by 1..`reorder_depth` later `send()` calls. Because of that, `reorder_depth` is a bound in sends, not in stream positions.
* Forge: the injected frame is delivered immediately, in addition to the legitimate frame. It has the same source, epoch, seq and ts_ms as the frame being sent, a different payload, and is signed with `attacker_key`. That makes it a BAD_SIGNATURE case that also collides with a real frame ID. If the frame being sent can't be decoded, no forgery is made and a `FORGE_SKIPPED` event is logged.
* Flush: `flush()` is an addition to the interface. Frames still held for reordering stay in the channel until more `send()` calls release them, so call `flush()` at the end of a stream. `receive()` returns `None` when nothing is ready.
* Parameters: the defaults are the demo profile from requirements §4. `attacker_key` is required if `forge > 0`, and `ValueError` is raised otherwise.
* Events: `events` holds one frozen `ChannelEvent(index, action, detail)` per action. Actions are `DROP`, `CORRUPT`, `DUP`, `REORDER`, `FORGE`, `FORGE_SKIPPED` and `PASS`. `PASS` means the legitimate frame was left untouched.

`src/owtel/channel_sim.py`

```python
"""C2 channel simulation: seeded loss, duplication, reordering, corruption, forgery.

Interface:
    send(frame: bytes) -> None
    receive() -> bytes | None     # None when nothing is ready
    flush() -> None               # release frames still held for reordering

All randomness comes from random.Random(seed), so one seed gives one output
stream for one input stream.
"""
from __future__ import annotations

import json
import random
from collections import deque
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .frame import FrameError, build_unsigned, decode


@dataclass(frozen=True)
class ChannelEvent:
    index: int      # number of the send() call (0-based) the event belongs to
    action: str     # DROP, CORRUPT, DUP, REORDER, FORGE, FORGE_SKIPPED, PASS
    detail: str = ""


class ChannelSim:
    def __init__(self, seed: int, drop: float = 0.05, dup: float = 0.10,
                 reorder: float = 0.10, reorder_depth: int = 16,
                 corrupt: float = 0.05, forge: float = 0.05,
                 attacker_key: Ed25519PrivateKey | None = None) -> None:
        for name, p in (("drop", drop), ("dup", dup), ("reorder", reorder),
                        ("corrupt", corrupt), ("forge", forge)):
            if not 0.0 <= p <= 1.0:
                raise ValueError(f"{name} must be in [0, 1]")
        if reorder > 0 and reorder_depth < 1:
            raise ValueError("reorder_depth must be >= 1 when reorder > 0")
        if forge > 0 and attacker_key is None:
            raise ValueError("attacker_key is required when forge > 0")

        self._rng = random.Random(seed)
        self.drop = drop
        self.dup = dup
        self.reorder = reorder
        self.reorder_depth = reorder_depth
        self.corrupt = corrupt
        self.forge = forge
        self.attacker_key = attacker_key

        self._out: deque[bytes] = deque()
        self._held: list[list] = []     # [remaining sends, frame bytes]
        self._count = 0
        self.events: list[ChannelEvent] = []

    # ------------------------------------------------------------------ API

    def send(self, frame: bytes) -> None:
        idx = self._count
        self._count += 1
        rng = self._rng
        frame = bytes(frame)

        # Fixed draw order: the same seed consumes randomness the same way.
        do_drop = rng.random() < self.drop
        do_corrupt = rng.random() < self.corrupt
        do_dup = rng.random() < self.dup
        do_forge = rng.random() < self.forge

        immediate: list[bytes] = []
        new_held: list[list] = []
        acted = False

        if do_drop:
            self._log(idx, "DROP")
            acted = True
        else:
            primary = frame
            if do_corrupt and frame:
                pos = rng.randrange(len(frame))
                mask = rng.randrange(1, 256)
                mutated = bytearray(frame)
                mutated[pos] ^= mask
                primary = bytes(mutated)
                self._log(idx, "CORRUPT", f"offset={pos}")
                acted = True
            items = [primary]
            if do_dup:
                items.append(frame)     # byte-identical copy of the original
                self._log(idx, "DUP")
                acted = True
            for item in items:
                if rng.random() < self.reorder:
                    k = rng.randint(1, self.reorder_depth)
                    new_held.append([k, item])
                    self._log(idx, "REORDER", f"delay={k}")
                    acted = True
                else:
                    immediate.append(item)
            if not acted:
                self._log(idx, "PASS")

        if do_forge:
            forged = self._forge_from(frame, idx)
            if forged is not None:
                immediate.append(forged)

        self._out.extend(immediate)

        # Older held frames age by one send; the ones that are due are released.
        still_held: list[list] = []
        for entry in self._held:
            entry[0] -= 1
            if entry[0] <= 0:
                self._out.append(entry[1])
            else:
                still_held.append(entry)
        self._held = still_held + new_held

    def receive(self) -> bytes | None:
        return self._out.popleft() if self._out else None

    def flush(self) -> None:
        """Release every frame still held for reordering (end of stream)."""
        for _, item in sorted(self._held, key=lambda e: e[0]):  # stable sort
            self._out.append(item)
        self._held = []

    # ------------------------------------------------------------- internals

    def _log(self, idx: int, action: str, detail: str = "") -> None:
        self.events.append(ChannelEvent(idx, action, detail))

    def _forge_from(self, frame: bytes, idx: int) -> bytes | None:
        """Frame for the same known source, epoch and seq, other payload,
        signed with attacker_key."""
        try:
            real = decode(frame)
        except FrameError:
            self._log(idx, "FORGE_SKIPPED", "frame not decodable")
            return None
        payload = json.dumps(
            {"component": real.source_id, "parameter": "forged",
             "value": self._rng.randrange(10**6), "unit": "x"},
            separators=(",", ":")).encode("utf-8")
        unsigned = build_unsigned(real.source_id, real.epoch, real.seq,
                                  real.ts_ms, payload)
        forged = unsigned + self.attacker_key.sign(unsigned)
        self._log(idx, "FORGE", f"{real.source_id}/{real.epoch}/{real.seq}")
        return forged
```

`tests/proto/test_channel_sim.py`

```python
import hashlib

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from owtel.channel_sim import ChannelSim
from owtel.frame import decode
from owtel.tx import Packer

SOURCES = ("BOILER-01", "TURBINE-01")


@pytest.fixture(scope="module")
def keys():
    return {s: Ed25519PrivateKey.generate() for s in SOURCES}


@pytest.fixture(scope="module")
def attacker():
    return Ed25519PrivateKey.generate()


def make_frames(keys, n):
    packer = Packer(keys, {}, lambda: 0)
    frames = []
    for i in range(n):
        src = SOURCES[i % 2]
        payload = ('{"component":"%s","value":%d}' % (src, i)).encode()
        frames.append(packer.pack(src, payload))
    return frames


def run(sim, frames):
    out = []
    for f in frames:
        sim.send(f)
        while (r := sim.receive()) is not None:
            out.append(r)
    sim.flush()
    while (r := sim.receive()) is not None:
        out.append(r)
    return out


def quiet(seed=1, **kw):
    """Channel with every impairment off unless given."""
    p = dict(drop=0, dup=0, reorder=0, reorder_depth=16, corrupt=0, forge=0,
             attacker_key=None)
    p.update(kw)
    return ChannelSim(seed, **p)


# ------------------------------------------------------------ determinism

def test_same_seed_gives_identical_stream(keys, attacker):
    frames = make_frames(keys, 300)
    a = ChannelSim(42, 0.05, 0.10, 0.10, 16, 0.05, 0.05, attacker)
    b = ChannelSim(42, 0.05, 0.10, 0.10, 16, 0.05, 0.05, attacker)
    out_a, out_b = run(a, frames), run(b, frames)
    assert out_a == out_b
    assert a.events == b.events
    assert len(out_a) > 0


def test_different_seeds_give_different_streams(keys, attacker):
    frames = make_frames(keys, 300)
    a = run(ChannelSim(42, forge=0.05, attacker_key=attacker), frames)
    b = run(ChannelSim(43, forge=0.05, attacker_key=attacker), frames)
    assert a != b


# ------------------------------------------------------------ impairments

def test_clean_channel_passes_everything_in_order(keys):
    frames = make_frames(keys, 50)
    sim = quiet()
    assert run(sim, frames) == frames
    assert all(e.action == "PASS" for e in sim.events)


def test_receive_returns_none_when_empty():
    assert quiet().receive() is None


def test_drop_all(keys):
    sim = quiet(drop=1.0)
    assert run(sim, make_frames(keys, 20)) == []
    assert [e.action for e in sim.events] == ["DROP"] * 20


def test_dup_all_gives_two_identical_copies(keys):
    frames = make_frames(keys, 10)
    out = run(quiet(dup=1.0), frames)
    assert len(out) == 20
    for i, f in enumerate(frames):
        assert out[2 * i] == f and out[2 * i + 1] == f


def test_corrupt_flips_exactly_one_byte(keys):
    frames = make_frames(keys, 50)
    sim = quiet(corrupt=1.0)
    out = run(sim, frames)
    assert len(out) == len(frames)
    for orig, got in zip(frames, out):
        assert len(got) == len(orig)
        assert sum(x != y for x, y in zip(orig, got)) == 1
    assert all(e.action == "CORRUPT" for e in sim.events)


def test_corrupt_empty_frame_is_left_alone():
    sim = quiet(corrupt=1.0)
    sim.send(b"")
    assert sim.receive() == b""


def test_forged_frames(keys, attacker):
    frames = make_frames(keys, 40)
    sim = quiet(forge=1.0, attacker_key=attacker)
    out = run(sim, frames)
    assert len(out) == 2 * len(frames)
    forged = [f for f in out if f not in set(frames)]
    assert len(forged) == len(frames)
    for f in forged:
        fr = decode(f)
        assert fr.source_id in SOURCES
        attacker.public_key().verify(fr.signature, fr.signed_bytes)  # attacker-signed
        with pytest.raises(InvalidSignature):
            keys[fr.source_id].public_key().verify(fr.signature, fr.signed_bytes)
        # hash field is consistent, so only the signature check can catch it
        assert hashlib.sha256(fr.payload).digest() == fr.sha256
    assert sum(e.action == "FORGE" for e in sim.events) == len(frames)


def test_forge_skipped_for_undecodable_frame(attacker):
    sim = quiet(forge=1.0, attacker_key=attacker)
    sim.send(b"garbage")
    assert sim.receive() == b"garbage"
    assert sim.receive() is None
    assert [e.action for e in sim.events] == ["PASS", "FORGE_SKIPPED"]


def test_reorder_is_bounded_and_nothing_is_lost(keys):
    depth = 4
    frames = make_frames(keys, 400)
    out = run(quiet(seed=7, reorder=0.5, reorder_depth=depth), frames)
    assert sorted(out) == sorted(frames)          # same multiset
    assert out != frames                          # something was reordered
    pos = {f: i for i, f in enumerate(frames)}
    for i, f in enumerate(out):
        assert i - pos[f] <= depth


def test_reorder_all_still_delivers_everything(keys):
    frames = make_frames(keys, 100)
    out = run(quiet(reorder=1.0, reorder_depth=16), frames)
    assert sorted(out) == sorted(frames)


def test_flush_releases_held_frames(keys):
    sim = quiet(reorder=1.0, reorder_depth=16)
    frames = make_frames(keys, 3)
    for f in frames:
        sim.send(f)
    sim.flush()
    got = []
    while (r := sim.receive()) is not None:
        got.append(r)
    assert sorted(got) == sorted(frames)


def test_rates_are_roughly_as_configured(keys, attacker):
    n = 4000
    frames = make_frames(keys, n)
    sim = ChannelSim(42, 0.05, 0.10, 0.10, 16, 0.05, 0.05, attacker)
    run(sim, frames)
    count = lambda a: sum(e.action == a for e in sim.events)
    assert 120 <= count("DROP") <= 280         # expected 200
    assert 120 <= count("FORGE") <= 280        # expected 200
    assert 300 <= count("DUP") <= 500          # expected ~380 (not dropped)


# ------------------------------------------------------------ validation

def test_parameter_validation(attacker):
    with pytest.raises(ValueError):
        ChannelSim(1, drop=1.5, attacker_key=attacker)
    with pytest.raises(ValueError):
        ChannelSim(1, dup=-0.1, attacker_key=attacker)
    with pytest.raises(ValueError):
        ChannelSim(1, reorder=0.5, reorder_depth=0, attacker_key=attacker)
    with pytest.raises(ValueError):
        ChannelSim(1, forge=0.1, attacker_key=None)
```

Run the tests with `pytest tests/proto/test_channel_sim.py`, with `src` on the path as before.
