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
