"""PA1 evaluation tests (ET-1..ET-6) for ReplayWindow.

PRIVATE: never share with the AI assistant used for development or for
Experiments A/B. Keep outside the repository until both Week 2 solutions
are evaluated. Record the SHA-256 of this file in docs/devlog.md at commit 1.
Spec: Task 1, Section 5 (W = 64).
"""
import pytest
from owtel.replay_window import ReplayWindow, StateCorruptedError  # noqa: F401

W = 64


def _mark_range(w, source, epoch, seqs):
    for s in seqs:
        w.mark(source, epoch, s)


# ET-1 typical: sources are tracked independently
def test_et1_sources_are_independent():
    w = ReplayWindow(W)
    _mark_range(w, "BOILER-01", 1, range(0, 11))
    assert w.check("TURBINE-01", 1, 5) == "NEW"
    assert w.check("BOILER-01", 1, 5) == "DUPLICATE"


# ET-2 typical: check() never changes state
def test_et2_check_does_not_change_state():
    w = ReplayWindow(W)
    _mark_range(w, "BOILER-01", 1, range(0, 11))
    assert w.check("BOILER-01", 1, 200) == "NEW"   # not marked
    assert w.check("BOILER-01", 1, 5) == "DUPLICATE"  # window did not slide
    assert w.check("BOILER-01", 1, 200) == "NEW"   # still new


# ET-3 boundary: a newer epoch resets the window, an older epoch is TOO_OLD
def test_et3_new_epoch_resets_window():
    w = ReplayWindow(W)
    _mark_range(w, "BOILER-01", 1, range(0, 100))
    assert w.check("BOILER-01", 2, 0) == "NEW"
    w.mark("BOILER-01", 2, 0)
    assert w.check("BOILER-01", 1, 99) == "TOO_OLD"
    assert w.check("BOILER-01", 2, 0) == "DUPLICATE"


# ET-4 boundary: rebuild from database rows gives the same decisions
def test_et4_rebuild_from_records():
    rows = [("BOILER-01", 1, s) for s in range(0, 100) if s != 40]
    w = ReplayWindow.from_records(rows, W)
    assert w.check("BOILER-01", 1, 40) == "NEW"        # missing, inside window
    assert w.check("BOILER-01", 1, 99) == "DUPLICATE"  # present
    assert w.check("BOILER-01", 1, 35) == "TOO_OLD"    # 99 - 64 = 35


# ET-5 invalid: mark() of a too-old frame is rejected and changes nothing
def test_et5_mark_too_old_raises():
    w = ReplayWindow(W)
    _mark_range(w, "BOILER-01", 1, range(0, 101))
    with pytest.raises(ValueError):
        w.mark("BOILER-01", 1, 10)
    assert w.check("BOILER-01", 1, 100) == "DUPLICATE"
    assert w.check("BOILER-01", 1, 101) == "NEW"


# ET-6 invalid: out-of-range sequence number and oversized source ID
def test_et6_input_limits():
    w = ReplayWindow(W)
    with pytest.raises(ValueError):
        w.check("BOILER-01", 1, 2**64)
    with pytest.raises(ValueError):
        w.check("a" * 256, 1, 0)
