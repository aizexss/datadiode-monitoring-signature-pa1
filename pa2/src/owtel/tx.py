"""C1 TX packer: assigns epoch/seq, hashes, signs, keeps a send log."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Callable, Mapping

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .frame import build_unsigned


@dataclass(frozen=True)
class SendLogEntry:
    source: str
    epoch: int
    seq: int
    payload_sha256: str    # hex


class Packer:
    """Packer(keys, epochs, clock).

    keys   -- {source_id: Ed25519PrivateKey}
    epochs -- {source_id: starting epoch}; a source not listed starts at 1
    clock  -- callable returning the sender time in milliseconds (int)
    """

    def __init__(self, keys: Mapping[str, Ed25519PrivateKey],
                 epochs: Mapping[str, int],
                 clock: Callable[[], int]) -> None:
        self._keys = dict(keys)
        self._epochs = {s: epochs.get(s, 1) for s in self._keys}
        self._next_seq = {s: 0 for s in self._keys}
        self._clock = clock
        self.send_log: list[SendLogEntry] = []

    def epoch_of(self, source: str) -> int:
        return self._epochs[source]

    def restart(self, source: str | None = None) -> None:
        """Simulate a sender restart: epoch += 1, SEQ starts again from 0.

        Applies to one source, or to all sources if `source` is None.
        """
        targets = list(self._keys) if source is None else [source]
        for s in targets:
            if s not in self._keys:
                raise ValueError(f"unknown source: {s!r}")
        for s in targets:
            self._epochs[s] += 1
            self._next_seq[s] = 0

    def pack(self, source: str, payload: bytes) -> bytes:
        """Return a signed frame; append an entry to send_log.

        On any error nothing changes (no seq consumed, no log entry).
        """
        key = self._keys.get(source)
        if key is None:
            raise ValueError(f"unknown source: {source!r}")
        epoch = self._epochs[source]
        seq = self._next_seq[source]
        unsigned = build_unsigned(source, epoch, seq, int(self._clock()), payload)
        frame = unsigned + key.sign(unsigned)

        self._next_seq[source] = seq + 1
        self.send_log.append(SendLogEntry(
            source=source,
            epoch=epoch,
            seq=seq,
            payload_sha256=hashlib.sha256(bytes(payload)).hexdigest(),
        ))
        return frame
