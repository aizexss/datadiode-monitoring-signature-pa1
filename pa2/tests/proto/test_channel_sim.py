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
