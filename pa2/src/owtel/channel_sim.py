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
