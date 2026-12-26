"""Week 2 integration of C6 ReplayWindow (solution B) into the C4 store.

Requirements §5: TOO_OLD -> QUARANTINE / TOO_OLD; DUPLICATE -> database lookup
(DUPLICATE or CONFLICT); NEW -> INSERT (UNIQUE as backstop), then mark and save;
if load fails, rebuild with from_records and log STATE_REBUILT.
Also AC-11 (window vs records on the seed-42 stream), AC-12 and AC-13.
Integration code and these tests: Claude Opus 5.5 (see docs/devlog.md).
"""
import hashlib
import os
import random

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from owtel.frame import build_unsigned
from owtel.replay_window import ReplayWindow
from owtel.rx_verify import verify
from owtel.run_demo import run_demo
from owtel.store import Store

SRC = "BOILER-01"
KEY = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"c6-integration").digest())
PUB = {SRC: KEY.public_key()}


def frame(seq, payload=b'{"v":1}', epoch=1):
    unsigned = build_unsigned(SRC, epoch, seq, 0, payload)
    return verify(unsigned + KEY.sign(unsigned), PUB)


def open_store(tmp_path, run_id="r1"):
    return Store(str(tmp_path / "s.db"), run_id, 100,
                 window_path=str(tmp_path / "w.state"), window_size=64)


def test_too_old_is_quarantined_under_the_real_source(tmp_path):
    with open_store(tmp_path) as st:
        for q in range(100):
            assert st.apply(frame(q), q) == "FORWARD"
        before = st.records()
        assert st.apply(frame(10), 100) == "QUARANTINE"          # 10 <= 99 - 64
        e = st.decision_log()[-1]
        assert (e["verdict"], e["reason"], e["source_label"]) == ("QUARANTINE", "TOO_OLD", SRC)
        assert st.records() == before
        assert st.stats()["sources"][SRC]["reasons"]["TOO_OLD"] == 1
        assert f"{SRC} (unverified)" not in st.stats()["sources"]


def test_lower_edge_of_window_still_goes_to_the_database(tmp_path):
    with open_store(tmp_path) as st:
        for q in range(100):
            st.apply(frame(q), q)
        assert st.apply(frame(36), 100) == "DUPLICATE"           # 36 = 99 - 64 + 1
        assert st.apply(frame(36, b'{"v":2}'), 101) == "CONFLICT"
        assert st.apply(frame(35), 102) == "QUARANTINE"          # 35 = 99 - 64


def test_window_survives_restart(tmp_path):
    with open_store(tmp_path, "r1") as st:
        for q in range(70):
            st.apply(frame(q), q)
    with open_store(tmp_path, "r2") as st:
        assert st.events() == []                                 # loaded, not rebuilt
        assert st.window.check(SRC, 1, 69) == "DUPLICATE"
        assert st.apply(frame(69), 0) == "DUPLICATE"
        assert st.apply(frame(3), 1) == "QUARANTINE"             # TOO_OLD after restart
        assert st.apply(frame(70), 2) == "FORWARD"


@pytest.mark.parametrize("damage", ["flip", "truncate", "delete"])
def test_damaged_or_missing_state_is_rebuilt_from_records(tmp_path, damage):
    with open_store(tmp_path, "r1") as st:
        for q in range(70):
            st.apply(frame(q), q)
        expected = [st.window.check(SRC, 1, q) for q in range(140)]
    path = tmp_path / "w.state"
    raw = path.read_bytes()
    if damage == "flip":
        path.write_bytes(raw[:-5] + bytes([raw[-5] ^ 1]) + raw[-4:])
    elif damage == "truncate":
        path.write_bytes(raw[: len(raw) // 2])
    else:
        os.remove(path)
    with open_store(tmp_path, "r2") as st:
        assert [e["kind"] for e in st.events()] == ["STATE_REBUILT"]
        assert [st.window.check(SRC, 1, q) for q in range(140)] == expected
        assert ReplayWindow.load(str(path), 64).check(SRC, 1, 69) == "DUPLICATE"


def test_fresh_store_without_state_file_logs_nothing(tmp_path):
    with open_store(tmp_path) as st:
        assert st.events() == []
        assert st.apply(frame(0), 0) == "FORWARD"
    assert (tmp_path / "w.state").exists()


def test_window_new_but_row_exists_hits_unique_backstop(tmp_path):
    with open_store(tmp_path) as st:
        assert st.apply(frame(5), 0) == "FORWARD"
        st.window = ReplayWindow(64)                             # simulate a lost window
        assert st.apply(frame(5), 1) == "DUPLICATE"
        assert st.apply(frame(5, b'{"v":9}'), 2) == "CONFLICT"
        assert len(st.records()) == 1


def test_ac11_window_agrees_with_records_on_seeded_stream(tmp_path):
    res = run_demo(42, 300, tmp_path / "d.db", tmp_path)
    with Store(str(res.db_path), res.log["run_id"]) as st:
        log = [e for e in st.decision_log()
               if e["verdict"] in ("FORWARD", "DUPLICATE", "CONFLICT")]
    w, accepted, mismatches = ReplayWindow(64), set(), 0
    for e in log:
        k = (e["source"], e["epoch"], e["seq"])
        v = w.check(*k)
        assert v != "TOO_OLD"                                    # reorder depth 16 < W
        mismatches += (v == "NEW") != (k not in accepted)
        if k not in accepted:
            accepted.add(k)
            w.mark(*k)
    assert mismatches == 0 and len(log) > 0
    assert res.log["reasons"].get("TOO_OLD", 0) == 0


def test_ac12_state_size_does_not_grow_with_stream_length():
    sizes = []
    for n in (1_000, 10_000, 100_000):
        w = ReplayWindow(64)
        for i in range(n):
            w.mark("BOILER-01" if i % 2 else "TURBINE-01", 1, i // 2)
        sizes.append(w.state_size_bytes())
    assert len(set(sizes)) == 1 and sizes[0] <= 2 * 300


def test_ac13_split_save_load_gives_identical_decisions(tmp_path):
    rng = random.Random(5)
    stream = [(SRC, 1, rng.randint(0, 300)) for _ in range(500)]

    def run(w, items):
        out = []
        for it in items:
            v = w.check(*it)
            out.append(v)
            if v == "NEW":
                w.mark(*it)
        return out

    full = run(ReplayWindow(64), stream)
    for k in (1, 50, 250, 499):
        w = ReplayWindow(64)
        first = run(w, stream[:k])
        p = str(tmp_path / f"split{k}.state")
        w.save(p)
        assert first + run(ReplayWindow.load(p, 64), stream[k:]) == full
