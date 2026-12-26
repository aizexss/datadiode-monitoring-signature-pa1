"""C3 RX verifier: pure function, no network, no disk.

Check order: structure (decode) -> SHA-256 of PAYLOAD -> known source -> signature.
No exception leaves verify().
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Mapping

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .frame import MALFORMED, UNSUPPORTED_VERSION, Frame, FrameError, decode

VERIFIED = "VERIFIED"
QUARANTINE = "QUARANTINE"

HASH_MISMATCH = "HASH_MISMATCH"
UNKNOWN_SOURCE = "UNKNOWN_SOURCE"
BAD_SIGNATURE = "BAD_SIGNATURE"


@dataclass(frozen=True)
class Decision:
    verdict: str                 # VERIFIED or QUARANTINE
    reason: str | None           # None when VERIFIED
    frame_sha256: str            # hex SHA-256 of all received bytes
    frame: Frame | None          # decoded frame if decoding succeeded


def verify(data: bytes, keys: Mapping[str, Ed25519PublicKey]) -> Decision:
    """Verify received bytes. Never raises."""
    try:
        raw = bytes(data) if isinstance(data, (bytes, bytearray, memoryview)) else b""
    except Exception:            # e.g. a released memoryview
        raw = b""
    digest = hashlib.sha256(raw).hexdigest()
    frame: Frame | None = None
    try:
        try:
            frame = decode(raw)  # decode the same bytes that were hashed
        except FrameError as exc:
            return Decision(QUARANTINE, exc.reason, digest, None)

        if hashlib.sha256(frame.payload).digest() != frame.sha256:
            return Decision(QUARANTINE, HASH_MISMATCH, digest, frame)

        key = keys.get(frame.source_id)
        if key is None:
            return Decision(QUARANTINE, UNKNOWN_SOURCE, digest, frame)

        try:
            key.verify(frame.signature, frame.signed_bytes)
        except Exception:        # InvalidSignature, or a key that cannot verify
            return Decision(QUARANTINE, BAD_SIGNATURE, digest, frame)

        return Decision(VERIFIED, None, digest, frame)
    except Exception:            # backstop: AC-10 forbids any exception
        return Decision(QUARANTINE, MALFORMED, digest, frame)
