"""DT-1…DT-6 (Task 1, Section 8). May be shared with the AI assistant (Experiment B).

Marked xfail until the Week 2 implementation exists.
"""
import pytest

from owtel.replay_window import ReplayWindow, StateCorruptedError

pytestmark = pytest.mark.xfail(raises=NotImplementedError, strict=False,
                               reason="ReplayWindow is Week 2 functionality")
S = "BOILER-01"


def feed(w, seqs, epoch=1):
    out = []
    for q in seqs:
        r = w.check(S, epoch, q)
        out.append(r)
        if r == "NEW":
            w.mark(S, epoch, q)
    return out


def test_dt1_sequential_stream_all_new():
    assert feed(ReplayWindow(64), range(100)) == ["NEW"] * 100


def test_dt2_repeat_and_late_frame():
    w = ReplayWindow(64)
    for q in range(21):
        w.mark(S, 1, q)
    w.mark(S, 1, 30)
    assert [w.check(S, 1, q) for q in (15, 21, 25)] == ["DUPLICATE", "NEW", "NEW"]


def test_dt3_lower_edge_of_window():
    w = ReplayWindow(64)
    for q in range(101):
        if q not in (36, 37):
            w.mark(S, 1, q)
    assert w.check(S, 1, 37) == "NEW"
    assert w.check(S, 1, 36) == "TOO_OLD"


def test_dt4_save_load_restart(tmp_path):
    w = ReplayWindow(64)
    for q in range(100):
        w.mark(S, 1, q)
    p = str(tmp_path / "window.state")
    w.save(p)
    w2 = ReplayWindow.load(p)
    assert [w2.check(S, 1, q) for q in (99, 100, 35)] == ["DUPLICATE", "NEW", "TOO_OLD"]


def test_dt5_invalid_inputs():
    w = ReplayWindow(64)
    with pytest.raises(ValueError):
        w.check(S, 1, -1)
    with pytest.raises(ValueError):
        w.check("", 1, 0)


def test_dt6_corrupted_state_file(tmp_path):
    w = ReplayWindow(64)
    w.mark(S, 1, 0)
    p = tmp_path / "window.state"
    w.save(str(p))
    b = bytearray(p.read_bytes())
    b[len(b) // 2] ^= 0x01
    p.write_bytes(bytes(b))
    with pytest.raises(StateCorruptedError):
        ReplayWindow.load(str(p))
