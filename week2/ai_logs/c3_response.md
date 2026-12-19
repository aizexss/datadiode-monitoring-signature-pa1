# C3 — response of Claude Sonnet 5.5 (prompt 3, sent 2026-12-19 15:37, finished 15:38)

Saved verbatim. Prompt: `ai_logs/prompts_week1.md`, Prompt 3, plus the sentence "Use the existing frame.py and tx.py from your previous answers." (same chat).

---

Both files are below. I haven't run them, since this conversation has no shell.

* Decision fields: `verdict` is `"VERIFIED"` or `"QUARANTINE"`. `reason` is `None` when verified, otherwise one of the §3 reasons. `frame_sha256` is the hex SHA-256 of all received bytes, as the decision log needs it. `frame` is the decoded `Frame` whenever decoding succeeded, including for HASH_MISMATCH, UNKNOWN_SOURCE and BAD_SIGNATURE, so the frame ID can still be logged.
* Non-bytes input: `decode` rejects it as MALFORMED, and `frame_sha256` is then the hash of `b""`, because there are no received bytes to hash.
* Signature step: any failure while verifying, including a wrong key type in `keys`, counts as BAD_SIGNATURE, since the frame could not be authenticated.
* No-exception guarantee: a last-resort `except Exception` returns QUARANTINE / MALFORMED. It should be unreachable for any input and is only a backstop for AC-10.
* AC-01 and AC-02 scope: `verify` has no database, so `tests/proto/test_verify.py` covers the verdicts and reasons. The "`records` unchanged, row count delta = 0" part belongs in the store tests, once `store.py` exists.
* AC-01 ordering: an altered payload also breaks the signature, but the hash check comes first, so the verdict is HASH_MISMATCH.

`src/owtel/rx_verify.py`

```python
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
    raw = bytes(data) if isinstance(data, (bytes, bytearray, memoryview)) else b""
    digest = hashlib.sha256(raw).hexdigest()
    frame: Frame | None = None
    try:
        try:
            frame = decode(data)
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
```

`tests/proto/test_verify.py`

```python
import hashlib
import random
import struct

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from owtel.frame import MAGIC
from owtel.rx_verify import Decision, verify
from owtel.tx import Packer

SRC = "BOILER-01"
PAYLOAD = b'{"component":"BOILER-01","parameter":"drum_pressure","value":12.6,"unit":"MPa"}'

# Offsets in a frame from BOILER-01
EPOCH_OFF = 4 + len(SRC)
SEQ_OFF = EPOCH_OFF + 4
TS_OFF = SEQ_OFF + 8


@pytest.fixture(scope="module")
def priv():
    return {SRC: Ed25519PrivateKey.generate(),
            "TURBINE-01": Ed25519PrivateKey.generate()}


@pytest.fixture(scope="module")
def pub(priv):
    return {s: k.public_key() for s, k in priv.items()}


@pytest.fixture
def good(priv):
    return Packer(priv, {}, lambda: 1_700_000_000_000).pack(SRC, PAYLOAD)


def flip(data, pos, mask=0x01):
    b = bytearray(data)
    b[pos] ^= mask
    return bytes(b)


def raw_frame(ver=1, magic=MAGIC, src=SRC.encode(), src_len=None, length=None,
              payload=PAYLOAD, sig=b"\x00" * 64):
    """Hand-built frame, so single fields can be made inconsistent."""
    if src_len is None:
        src_len = len(src)
    if length is None:
        length = len(payload)
    return (struct.pack(">HBB", magic, ver, src_len) + src
            + struct.pack(">IQQI32s", 1, 0, 0, length, hashlib.sha256(payload).digest())
            + payload + sig)


# ------------------------------------------------------------ valid frame

def test_valid_frame_is_verified(good, pub):
    d = verify(good, pub)
    assert isinstance(d, Decision)
    assert d.verdict == "VERIFIED" and d.reason is None
    assert d.frame is not None and d.frame.frame_id == (SRC, 1, 0)
    assert d.frame_sha256 == hashlib.sha256(good).hexdigest()


def test_verify_is_pure(good, pub):
    assert verify(good, pub) == verify(good, pub)


# ------------------------------------------------------------------ AC-01

def test_ac01_every_payload_byte_altered(good, pub):
    start = len(good) - 64 - len(PAYLOAD)
    for k in range(len(PAYLOAD)):
        d = verify(flip(good, start + k), pub)
        assert (d.verdict, d.reason) == ("QUARANTINE", "HASH_MISMATCH"), k
        assert d.frame is not None
        assert d.frame_sha256 == hashlib.sha256(flip(good, start + k)).hexdigest()


def test_ac01_altered_hash_field(good, pub):
    hash_off = TS_OFF + 8 + 4
    for k in range(32):
        d = verify(flip(good, hash_off + k), pub)
        assert (d.verdict, d.reason) == ("QUARANTINE", "HASH_MISMATCH"), k


# ------------------------------------------------------------------ AC-02

def test_ac02_unknown_source(pub):
    attacker = {"UNKNOWN-01": Ed25519PrivateKey.generate()}
    frame = Packer(attacker, {}, lambda: 0).pack("UNKNOWN-01", PAYLOAD)
    d = verify(frame, pub)
    assert (d.verdict, d.reason) == ("QUARANTINE", "UNKNOWN_SOURCE")
    assert d.frame is not None and d.frame.source_id == "UNKNOWN-01"


def test_ac02_known_source_signed_with_other_key(pub):
    other = {SRC: Ed25519PrivateKey.generate()}
    frame = Packer(other, {}, lambda: 0).pack(SRC, PAYLOAD)
    d = verify(frame, pub)
    assert (d.verdict, d.reason) == ("QUARANTINE", "BAD_SIGNATURE")


@pytest.mark.parametrize("name,off,size", [("EPOCH", EPOCH_OFF, 4),
                                           ("SEQ", SEQ_OFF, 8),
                                           ("TS_MS", TS_OFF, 8)])
def test_ac02_altered_header_field(good, pub, name, off, size):
    for k in range(size):
        d = verify(flip(good, off + k), pub)
        assert (d.verdict, d.reason) == ("QUARANTINE", "BAD_SIGNATURE"), (name, k)


def test_ac02_altered_signature_byte(good, pub):
    for k in range(64):
        d = verify(flip(good, len(good) - 64 + k), pub)
        assert (d.verdict, d.reason) == ("QUARANTINE", "BAD_SIGNATURE"), k


def test_ac02_altered_source_id_is_not_verified(good, pub):
    # BOILER-01 -> BOILER-02: no trusted key for that name
    d = verify(flip(good, 4 + len(SRC) - 1, 0x03), pub)
    assert (d.verdict, d.reason) == ("QUARANTINE", "UNKNOWN_SOURCE")


def test_ac02_known_source_signature_does_not_transfer(priv, pub):
    # frame of TURBINE-01 relabelled as BOILER-01 cannot pass
    t = Packer(priv, {}, lambda: 0).pack("TURBINE-01", PAYLOAD)
    d = verify(t, {"BOILER-01": pub[SRC]})
    assert (d.verdict, d.reason) == ("QUARANTINE", "UNKNOWN_SOURCE")


# ------------------------------------------------------------------ AC-10

def test_ac10_empty_input(pub):
    d = verify(b"", pub)
    assert (d.verdict, d.reason) == ("QUARANTINE", "MALFORMED")
    assert d.frame is None
    assert d.frame_sha256 == hashlib.sha256(b"").hexdigest()


def test_ac10_shorter_than_header(good, pub):
    header_len = 4 + len(SRC) + 56
    for n in range(header_len):
        d = verify(good[:n], pub)
        assert (d.verdict, d.reason) == ("QUARANTINE", "MALFORMED"), n


def test_ac10_every_truncation(good, pub):
    for n in range(len(good)):
        d = verify(good[:n], pub)
        assert (d.verdict, d.reason) == ("QUARANTINE", "MALFORMED"), n


def test_ac10_len_not_matching_actual(pub):
    for length in (len(PAYLOAD) + 1, len(PAYLOAD) - 1, 0):
        d = verify(raw_frame(length=length), pub)
        assert (d.verdict, d.reason) == ("QUARANTINE", "MALFORMED"), length


def test_ac10_trailing_byte(good, pub):
    d = verify(good + b"\x00", pub)
    assert (d.verdict, d.reason) == ("QUARANTINE", "MALFORMED")


def test_ac10_wrong_magic(good, pub):
    assert verify(raw_frame(magic=0x1234), pub).reason == "MALFORMED"
    assert verify(b"\x00" * 200, pub).reason == "MALFORMED"
    assert verify(flip(good, 0), pub).reason == "MALFORMED"


def test_ac10_len_over_4096(pub):
    d = verify(raw_frame(payload=b"x" * 4097), pub)
    assert (d.verdict, d.reason) == ("QUARANTINE", "MALFORMED")


def test_ac10_unknown_version(pub):
    for ver in (0, 2, 255):
        d = verify(raw_frame(ver=ver), pub)
        assert (d.verdict, d.reason) == ("QUARANTINE", "UNSUPPORTED_VERSION"), ver


@pytest.mark.parametrize("bad", [None, 123, "text", [1, 2, 3], object()])
def test_ac10_non_bytes_input(bad, pub):
    d = verify(bad, pub)
    assert (d.verdict, d.reason) == ("QUARANTINE", "MALFORMED")


def test_ac10_random_garbage_never_raises(pub):
    rng = random.Random(42)
    for _ in range(2000):
        data = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 300)))
        d = verify(data, pub)
        assert d.verdict == "QUARANTINE"
        assert d.reason in {"MALFORMED", "UNSUPPORTED_VERSION", "HASH_MISMATCH",
                            "UNKNOWN_SOURCE", "BAD_SIGNATURE"}


def test_ac10_no_single_byte_change_is_ever_verified(good, pub):
    for i in range(len(good)):
        d = verify(flip(good, i, 0xFF), pub)
        assert d.verdict == "QUARANTINE", i


def test_ac10_broken_key_mapping_does_not_raise(good):
    d = verify(good, {SRC: object()})
    assert (d.verdict, d.reason) == ("QUARANTINE", "BAD_SIGNATURE")
    d = verify(good, {})
    assert (d.verdict, d.reason) == ("QUARANTINE", "UNKNOWN_SOURCE")
```

Run the tests with `pytest tests/proto/test_verify.py`, with `src` on the path as before.
