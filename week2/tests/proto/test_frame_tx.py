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
