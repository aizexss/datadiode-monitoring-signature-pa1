# C1 — response of Claude Sonnet 5.5 (prompt 1, sent 2026-12-19 15:20, finished ~15:22)

Saved verbatim. Prompt: see `prompts_week1.md`, Prompt 1; attachments: docs/requirements.md, docs/context.md.

---

All three files are below. I haven't run them, since this conversation has no shell. A few design decisions are worth knowing before you paste them in.

* `decode` check order: it checks MAGIC first, then VER, then structure. An unknown VER therefore gets `UNSUPPORTED_VERSION` even if the rest of the bytes don't fit the version-1 layout, because a future version may have a different layout.
* `decode` and hashes: `decode` does not check the hash or the signature. That is left to C3, so a hash mismatch can still be reported as `HASH_MISMATCH`.
* Extra `Frame` field: `Frame` carries `signed_bytes` (MAGIC through PAYLOAD) so C3 can verify the signature without re-encoding.
* `Packer` keys: `keys` is `dict[str, Ed25519PrivateKey]`. The `epochs` dict gives each source's starting epoch, and a source missing from it starts at epoch 1.
* `restart()` behaviour: it increments the epoch and resets SEQ to 0 for one source, or for all sources if none is given.
* Failed `pack` calls: a failed `pack` (unknown source, payload over 4096 bytes) changes no counters and adds no send-log entry.
* `send_log` hash format: `payload_sha256` is stored as a hex string.

`src/owtel/frame.py`

```python
"""Frame format (requirements section 3). Numbers are big-endian.

Layout:
    MAGIC(2) VER(1) SRC_LEN(1) SOURCE_ID(SRC_LEN) EPOCH(4) SEQ(8) TS_MS(8)
    LEN(4) SHA256(32) PAYLOAD(LEN) SIG(64)

The signature covers every byte from MAGIC to the end of PAYLOAD.
"""
from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass

MAGIC = 0x4F57
VERSION = 1
MAX_PAYLOAD = 4096
HASH_LEN = 32
SIG_LEN = 64

_PREFIX = struct.Struct(">HBB")             # MAGIC, VER, SRC_LEN
_FIXED = struct.Struct(">IQQI32s")          # EPOCH, SEQ, TS_MS, LEN, SHA256
_PREFIX_LEN = _PREFIX.size                  # 4
_FIXED_LEN = _FIXED.size                    # 56

MALFORMED = "MALFORMED"
UNSUPPORTED_VERSION = "UNSUPPORTED_VERSION"


class FrameError(Exception):
    """Raised by decode(); `reason` is MALFORMED or UNSUPPORTED_VERSION."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Frame:
    magic: int
    version: int
    source_id: str
    epoch: int
    seq: int
    ts_ms: int
    length: int
    sha256: bytes          # SHA256 field as transmitted (32 bytes)
    payload: bytes
    signature: bytes       # 64 bytes
    signed_bytes: bytes    # bytes from MAGIC to the end of PAYLOAD

    @property
    def frame_id(self) -> tuple[str, int, int]:
        return (self.source_id, self.epoch, self.seq)


def build_unsigned(source: str, epoch: int, seq: int, ts_ms: int,
                   payload: bytes) -> bytes:
    """Return the frame bytes from MAGIC to the end of PAYLOAD (no SIG).

    Computes the SHA256 field from `payload`. Raises ValueError on invalid input.
    """
    if not isinstance(source, str):
        raise ValueError("source must be a string")
    src = source.encode("utf-8")
    if not 1 <= len(src) <= 255:
        raise ValueError("source must be 1..255 UTF-8 bytes")
    if not isinstance(epoch, int) or not 0 <= epoch < 2**32:
        raise ValueError("epoch out of range")
    if not isinstance(seq, int) or not 0 <= seq < 2**64:
        raise ValueError("seq out of range")
    if not isinstance(ts_ms, int) or not 0 <= ts_ms < 2**64:
        raise ValueError("ts_ms out of range")
    if not isinstance(payload, (bytes, bytearray, memoryview)):
        raise ValueError("payload must be bytes")
    payload = bytes(payload)
    if len(payload) > MAX_PAYLOAD:
        raise ValueError(f"payload longer than {MAX_PAYLOAD} bytes")
    digest = hashlib.sha256(payload).digest()
    return (
        _PREFIX.pack(MAGIC, VERSION, len(src))
        + src
        + _FIXED.pack(epoch, seq, ts_ms, len(payload), digest)
        + payload
    )


def decode(data: bytes) -> Frame:
    """Parse received bytes into a Frame.

    Checks structure only (not hash, not signature). Raises nothing except
    FrameError: MALFORMED or UNSUPPORTED_VERSION.
    """
    try:
        return _decode(data)
    except FrameError:
        raise
    except Exception as exc:  # defensive: decode must only raise FrameError
        raise FrameError(MALFORMED) from exc


def _decode(data: bytes) -> Frame:
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise FrameError(MALFORMED)
    raw = bytes(data)

    if len(raw) < 3:
        raise FrameError(MALFORMED)
    if int.from_bytes(raw[0:2], "big") != MAGIC:
        raise FrameError(MALFORMED)
    if raw[2] != VERSION:
        raise FrameError(UNSUPPORTED_VERSION)

    if len(raw) < _PREFIX_LEN:
        raise FrameError(MALFORMED)
    magic, version, src_len = _PREFIX.unpack_from(raw, 0)
    if src_len == 0:
        raise FrameError(MALFORMED)

    fixed_pos = _PREFIX_LEN + src_len
    payload_pos = fixed_pos + _FIXED_LEN
    if len(raw) < payload_pos + SIG_LEN:
        raise FrameError(MALFORMED)

    try:
        source_id = raw[_PREFIX_LEN:fixed_pos].decode("utf-8")
    except UnicodeDecodeError:
        raise FrameError(MALFORMED) from None

    epoch, seq, ts_ms, length, sha = _FIXED.unpack_from(raw, fixed_pos)
    if length > MAX_PAYLOAD:
        raise FrameError(MALFORMED)
    sig_pos = payload_pos + length
    if len(raw) != sig_pos + SIG_LEN:
        raise FrameError(MALFORMED)

    return Frame(
        magic=magic,
        version=version,
        source_id=source_id,
        epoch=epoch,
        seq=seq,
        ts_ms=ts_ms,
        length=length,
        sha256=sha,
        payload=raw[payload_pos:sig_pos],
        signature=raw[sig_pos:],
        signed_bytes=raw[:sig_pos],
    )
```

`src/owtel/tx.py`

```python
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
```

`tests/proto/test_frame_tx.py`

```python
import hashlib
import random
import struct

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from owtel.frame import (MAGIC, FrameError, build_unsigned, decode)
from owtel.tx import Packer

PAYLOAD = b'{"component":"BOILER-01","parameter":"drum_pressure","value":12.6,"unit":"MPa"}'


@pytest.fixture
def keys():
    return {"BOILER-01": Ed25519PrivateKey.generate(),
            "TURBINE-01": Ed25519PrivateKey.generate()}


@pytest.fixture
def packer(keys):
    return Packer(keys, {"BOILER-01": 1, "TURBINE-01": 1}, lambda: 1_700_000_000_000)


def raw_frame(ver=1, magic=MAGIC, src=b"BOILER-01", src_len=None, length=None,
              payload=PAYLOAD, sig=b"\x00" * 64):
    """Hand-built frame, so that single fields can be made inconsistent."""
    if src_len is None:
        src_len = len(src)
    if length is None:
        length = len(payload)
    return (struct.pack(">HBB", magic, ver, src_len) + src
            + struct.pack(">IQQI32s", 1, 0, 0, length, hashlib.sha256(payload).digest())
            + payload + sig)


def reason_of(data):
    with pytest.raises(FrameError) as ei:
        decode(data)
    return ei.value.reason


# ---------------------------------------------------------------- AC-10

def test_valid_hand_built_frame_decodes():
    assert decode(raw_frame()).source_id == "BOILER-01"


def test_empty_input():
    assert reason_of(b"") == "MALFORMED"


def test_input_shorter_than_header():
    good = raw_frame()
    header_len = 4 + len("BOILER-01") + 56
    for n in range(0, header_len):
        assert reason_of(good[:n]) == "MALFORMED", n


def test_every_truncation_is_malformed():
    good = raw_frame()
    for n in range(len(good)):
        assert reason_of(good[:n]) == "MALFORMED", n


def test_len_larger_than_actual():
    assert reason_of(raw_frame(length=len(PAYLOAD) + 1)) == "MALFORMED"


def test_len_smaller_than_actual():
    assert reason_of(raw_frame(length=len(PAYLOAD) - 1)) == "MALFORMED"


def test_extra_trailing_byte():
    assert reason_of(raw_frame() + b"\x00") == "MALFORMED"


def test_wrong_magic():
    assert reason_of(raw_frame(magic=0x1234)) == "MALFORMED"
    assert reason_of(b"\x00" * 200) == "MALFORMED"


def test_len_over_4096():
    big = b"x" * 4097
    assert reason_of(raw_frame(payload=big)) == "MALFORMED"


def test_len_exactly_4096_is_accepted():
    big = b"x" * 4096
    assert decode(raw_frame(payload=big)).length == 4096


def test_unknown_version():
    assert reason_of(raw_frame(ver=2)) == "UNSUPPORTED_VERSION"
    assert reason_of(raw_frame(ver=0)) == "UNSUPPORTED_VERSION"
    assert reason_of(raw_frame(ver=255)) == "UNSUPPORTED_VERSION"


def test_src_len_zero():
    assert reason_of(raw_frame(src=b"", src_len=0)) == "MALFORMED"


def test_src_len_beyond_data():
    assert reason_of(raw_frame(src_len=255)) == "MALFORMED"


def test_source_not_utf8():
    assert reason_of(raw_frame(src=b"\xff\xfe\xfd")) == "MALFORMED"


@pytest.mark.parametrize("bad", [None, 123, "text", [1, 2, 3]])
def test_non_bytes_input(bad):
    assert reason_of(bad) == "MALFORMED"


def test_random_garbage_never_raises_other_exceptions():
    rng = random.Random(42)
    for _ in range(2000):
        data = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 300)))
        try:
            decode(data)
        except FrameError as e:
            assert e.reason in ("MALFORMED", "UNSUPPORTED_VERSION")


def test_bit_flips_never_raise_other_exceptions(packer):
    good = packer.pack("BOILER-01", PAYLOAD)
    for i in range(len(good)):
        mutated = bytearray(good)
        mutated[i] ^= 0xFF
        try:
            decode(bytes(mutated))
        except FrameError:
            pass


# ------------------------------------------------------- build_unsigned

def test_build_unsigned_validation():
    with pytest.raises(ValueError):
        build_unsigned("", 1, 0, 0, b"x")
    with pytest.raises(ValueError):
        build_unsigned("A" * 256, 1, 0, 0, b"x")
    with pytest.raises(ValueError):
        build_unsigned("A", -1, 0, 0, b"x")
    with pytest.raises(ValueError):
        build_unsigned("A", 2**32, 0, 0, b"x")
    with pytest.raises(ValueError):
        build_unsigned("A", 1, -1, 0, b"x")
    with pytest.raises(ValueError):
        build_unsigned("A", 1, 2**64, 0, b"x")
    with pytest.raises(ValueError):
        build_unsigned("A", 1, 0, 0, b"x" * 4097)


# ------------------------------------------------------ round trip / TX

def test_round_trip_pack_decode(packer, keys):
    data = packer.pack("BOILER-01", PAYLOAD)
    f = decode(data)
    assert f.magic == MAGIC and f.version == 1
    assert f.source_id == "BOILER-01"
    assert (f.epoch, f.seq) == (1, 0)
    assert f.ts_ms == 1_700_000_000_000
    assert f.length == len(PAYLOAD) and f.payload == PAYLOAD
    assert f.sha256 == hashlib.sha256(PAYLOAD).digest()
    assert f.frame_id == ("BOILER-01", 1, 0)
    assert f.signed_bytes == data[:-64] and f.signature == data[-64:]
    keys["BOILER-01"].public_key().verify(f.signature, f.signed_bytes)  # no exception


def test_signature_rejects_other_key_and_altered_bytes(packer, keys):
    f = decode(packer.pack("BOILER-01", PAYLOAD))
    with pytest.raises(InvalidSignature):
        keys["TURBINE-01"].public_key().verify(f.signature, f.signed_bytes)
    altered = bytearray(f.signed_bytes)
    altered[-1] ^= 1
    with pytest.raises(InvalidSignature):
        keys["BOILER-01"].public_key().verify(f.signature, bytes(altered))


def test_seq_increments_per_source(packer):
    ids = [decode(packer.pack(s, PAYLOAD)).frame_id
           for s in ("BOILER-01", "BOILER-01", "TURBINE-01", "BOILER-01")]
    assert ids == [("BOILER-01", 1, 0), ("BOILER-01", 1, 1),
                   ("TURBINE-01", 1, 0), ("BOILER-01", 1, 2)]


def test_restart_increments_epoch_and_resets_seq(packer):
    packer.pack("BOILER-01", PAYLOAD)
    packer.pack("BOILER-01", PAYLOAD)
    packer.restart()
    f = decode(packer.pack("BOILER-01", PAYLOAD))
    assert (f.epoch, f.seq) == (2, 0)
    g = decode(packer.pack("TURBINE-01", PAYLOAD))
    assert (g.epoch, g.seq) == (2, 0)


def test_restart_single_source(packer):
    packer.restart("BOILER-01")
    assert decode(packer.pack("BOILER-01", PAYLOAD)).epoch == 2
    assert decode(packer.pack("TURBINE-01", PAYLOAD)).epoch == 1


def test_send_log(packer):
    packer.pack("BOILER-01", PAYLOAD)
    packer.pack("TURBINE-01", b"{}")
    log = packer.send_log
    assert [(e.source, e.epoch, e.seq) for e in log] == [
        ("BOILER-01", 1, 0), ("TURBINE-01", 1, 0)]
    assert log[0].payload_sha256 == hashlib.sha256(PAYLOAD).hexdigest()
    assert log[1].payload_sha256 == hashlib.sha256(b"{}").hexdigest()


def test_failed_pack_changes_nothing(packer):
    with pytest.raises(ValueError):
        packer.pack("UNKNOWN-01", PAYLOAD)
    with pytest.raises(ValueError):
        packer.pack("BOILER-01", b"x" * 4097)
    assert packer.send_log == []
    assert decode(packer.pack("BOILER-01", PAYLOAD)).seq == 0


def test_pack_is_deterministic_for_same_inputs(keys):
    a = Packer(keys, {"BOILER-01": 1}, lambda: 5)
    b = Packer(keys, {"BOILER-01": 1}, lambda: 5)
    assert a.pack("BOILER-01", PAYLOAD) == b.pack("BOILER-01", PAYLOAD)  # Ed25519 is deterministic
```

Run the tests with `pytest tests/proto/test_frame_tx.py`, with `src` on the path (for example `pip install -e .` or `PYTHONPATH=src`).
