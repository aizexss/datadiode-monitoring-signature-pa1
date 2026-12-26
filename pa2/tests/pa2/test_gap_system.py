"""PA2 acceptance checks AC-12..AC-14 and the threat-model controls on the real demo database."""
import hashlib
import json
import sqlite3
import urllib.request
from pathlib import Path
import threading

import pytest

from owtel import run_demo as demo
from owtel.api import make_server, route
from owtel.gap_analyzer import LOST, analyze
from owtel.gap_reader import read_snapshot
from owtel.store import Store

PA1_EXPORT_SHA256 = "19b35d6b5d26635ab959977b6822c9815da4466d53c71ba243552494647665f6"


@pytest.fixture(scope="module")
def runs(tmp_path_factory):
    d = tmp_path_factory.mktemp("pa2runs")
    plain = demo.run_demo(42, 1500, d / "plain.db", d)
    restart = demo.run_demo(42, 1500, d / "restart.db", d, restart_at={"BOILER-01": 750})
    return {"plain": plain, "restart": restart}


def file_sha(p: Path) -> str:
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def missing_reported(report):
    """{(source, epoch): set of seq reported LOST or PENDING} (needs max_gaps large enough)."""
    out = {}
    for src, rep in report["sources"].items():
        for e in rep["epochs"]:
            assert not e["gaps_truncated"]
            out[(src, e["epoch"])] = {s for g in e["gaps"] for s in range(g["first"], g["last"] + 1)}
    return out


def missing_true(result):
    """Ground truth: sent ids minus stored ids, limited to seq <= H of each (source, epoch)."""
    with Store(str(result.db_path), "check") as st:
        stored = {(r["source"], r["epoch"], r["seq"]) for r in st.records()}
    high = {}
    for s, e, q in stored:
        high[(s, e)] = max(high.get((s, e), -1), q)
    out = {k: set() for k in high}
    for x in result.send_log:
        k = (x.source, x.epoch)
        if (x.source, x.epoch, x.seq) not in stored and k in high and x.seq <= high[k]:
            out[k].add(x.seq)
    return out


# ------------------------------------------------------------------ AC-12 API

def call(store, path, method="GET"):
    return route(store, method, path)


def test_ac12_api(runs):
    with Store(str(runs["plain"].db_path), "api", window_path=str(runs["plain"].db_path) + ".window.state") as st:
        status, body = call(st, "/gaps")
        assert status == 200 and sorted(body["sources"]) == ["BOILER-01", "TURBINE-01"]
        status, body = call(st, "/gaps?source=BOILER-01")
        assert status == 200 and list(body["sources"]) == ["BOILER-01"]
        assert call(st, "/gaps?source=NOPE")[0] == 404
        for q in ("max_gaps=0", "max_gaps=abc", "max_gaps=1001", "max_gaps=-1",
                  "max_gaps=1&max_gaps=2", "source=A&source=B"):
            assert call(st, "/gaps?" + q)[0] == 400, q
        assert call(st, "/gaps", "POST")[0] == 405
        status, body = call(st, "/gaps?max_gaps=1000")
        assert status == 200 and body["max_gaps"] == 1000


def test_ac12_api_over_http(runs):
    with Store(str(runs["plain"].db_path), "api") as st:
        server = make_server(st, port=0)
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            url = f"http://127.0.0.1:{server.server_address[1]}/gaps?source=TURBINE-01"
            with urllib.request.urlopen(url, timeout=5) as resp:
                assert resp.status == 200
                body = json.loads(resp.read())
            assert list(body["sources"]) == ["TURBINE-01"]
        finally:
            server.shutdown()
            server.server_close()


# ---------------------------------------------------------- AC-13 ground truth

@pytest.mark.parametrize("name", ["plain", "restart"])
def test_ac13_ground_truth(runs, name):
    snap = read_snapshot(runs[name].db_path)
    report = analyze(snap.records, snap.too_old, window=demo.WINDOW_SIZE, max_gaps=10_000)
    assert missing_reported(report) == missing_true(runs[name])


def test_ac13_restart_epochs_and_too_old(runs):
    snap = read_snapshot(runs["restart"].db_path)
    rep = analyze(snap.records, snap.too_old, window=demo.WINDOW_SIZE)["sources"]["BOILER-01"]
    assert [e["epoch"] for e in rep["epochs"]] == [1, 2]
    old = rep["epochs"][0]
    assert old["pending"] == 0 and all(g["state"] == LOST for g in old["gaps"])
    assert sum(e["too_old_arrivals"] for e in rep["epochs"]) == len(snap.too_old) == 1


# ------------------------------------------------------------- AC-14 PA1 unchanged

def test_ac14_export_hash_unchanged(runs):
    assert runs["plain"].log["export_sha256"] == PA1_EXPORT_SHA256
    assert runs["plain"].log["verdicts"] == {"DUPLICATE": 265, "FORWARD": 2720, "QUARANTINE": 316}


def test_ac14_report_does_not_change_database(runs):
    db = runs["plain"].db_path
    before = file_sha(db)
    read_snapshot(db)
    with Store(str(db), "api") as st:
        assert call(st, "/gaps")[0] == 200
    assert file_sha(db) == before


# --------------------------------------------------------- threat-model controls

def test_t1_only_authenticated_identifiers_are_used(tmp_path, runs):
    """T1: a forged frame with a huge seq is quarantined (BAD_SIGNATURE) and creates no gap."""
    from owtel.frame import build_unsigned
    from owtel.rx_verify import verify
    db = tmp_path / "t1.db"
    keys = {"BOILER-01": demo.derive_key(42, "BOILER-01")}
    attacker = demo.derive_key(42, "ATTACKER")
    pub = {s: k.public_key() for s, k in keys.items()}
    with Store(str(db), "t1", window_path=str(db) + ".w") as st:
        for seq in range(10):
            u = build_unsigned("BOILER-01", 1, seq, seq, b"{}")
            st.apply(verify(u + keys["BOILER-01"].sign(u), pub), seq)
        u = build_unsigned("BOILER-01", 1, 2 ** 64 - 1, 99, b"{}")
        assert st.apply(verify(u + attacker.sign(u), pub), 99) == "QUARANTINE"
    snap = read_snapshot(db)
    e = analyze(snap.records, snap.too_old)["sources"]["BOILER-01"]["epochs"][0]
    assert e["highest_seq"] == 9 and e["gaps"] == []


def test_t4_reader_cannot_write(runs):
    """T4: the reader's connection is read-only."""
    from owtel.gap_reader import _connect_ro
    conn = _connect_ro(runs["plain"].db_path)
    try:
        with pytest.raises(sqlite3.OperationalError):
            conn.execute("DELETE FROM records")
    finally:
        conn.close()


def test_t5_tampered_row_fails_closed(tmp_path):
    """T5: a row edited outside the receiver (seq stored as text) gives 500, not a wrong report."""
    db = tmp_path / "t5.db"
    with Store(str(db), "t5") as st:
        pass
    conn = sqlite3.connect(db)
    conn.execute("INSERT INTO records (source, epoch, seq, payload, payload_sha256, received_at,"
                 " run_id) VALUES ('S', 1, 'oops', x'00', 'h', 0, 'x')")
    conn.commit()
    conn.close()
    with Store(str(db), "t5") as st:
        status, body = call(st, "/gaps")
    assert status == 500 and body["error"] == "invalid stored record"


def test_t2_large_response_is_bounded(runs):
    """T2: whatever the number of gaps, at most max_gaps ranges per epoch are returned."""
    with Store(str(runs["plain"].db_path), "api") as st:
        status, body = call(st, "/gaps?max_gaps=3")
    assert status == 200
    for rep in body["sources"].values():
        for e in rep["epochs"]:
            assert len(e["gaps"]) <= 3 and e["gaps_truncated"] is (e["gaps_total"] > 3)


def test_t7_server_binds_loopback_by_default(runs):
    """T7: the read-only API listens on 127.0.0.1 unless the operator chooses otherwise."""
    with Store(str(runs["plain"].db_path), "api") as st:
        server = make_server(st, port=0)
        try:
            assert server.server_address[0] == "127.0.0.1"
        finally:
            server.server_close()


def test_in_memory_store_gives_503():
    """Spec §8: /gaps needs a database file (C7a opens its own read-only connection)."""
    with Store(":memory:", "mem") as st:
        status, body = call(st, "/gaps")
    assert status == 503 and "database file" in body["error"]



def test_t1_unverified_too_old_label_is_ignored(tmp_path):
    """T1 (reader filter): a TOO_OLD log entry whose label is not the verified source id is not
    used, so a forged identifier cannot become a 'too old arrival'."""
    db = tmp_path / "t1b.db"
    with Store(str(db), "t1b") as st:
        pass
    conn = sqlite3.connect(db)
    off = 2 ** 63
    conn.executemany(
        "INSERT INTO records (source, epoch, seq, payload, payload_sha256, received_at, run_id)"
        " VALUES ('S', 1, ?, x'00', 'h', 0, 'x')", [(q - off,) for q in (0, 1, 3, 100)])
    conn.executemany(
        "INSERT INTO decision_log (run_id, received_at, verdict, reason, frame_sha256, source,"
        " epoch, seq, payload_sha256, source_label) VALUES ('x', 0, 'QUARANTINE', 'TOO_OLD',"
        " 'f', 'S', 1, ?, NULL, ?)", [(2 - off, "S (unverified)"), (2 - off, "OTHER")])
    conn.commit()
    conn.close()
    snap = read_snapshot(db)
    assert snap.too_old == []
    conn = sqlite3.connect(db)
    conn.execute("INSERT INTO decision_log (run_id, received_at, verdict, reason, frame_sha256,"
                 " source, epoch, seq, payload_sha256, source_label) VALUES ('x', 0,"
                 " 'QUARANTINE', 'TOO_OLD', 'f', 'S', 1, ?, NULL, 'S')", (2 - off,))
    conn.commit()
    conn.close()
    assert read_snapshot(db).too_old == [("S", 1, 2)]


def test_t3_unusual_source_text_is_harmless(runs):
    """T3: SQL-like or odd source text is only compared with report keys."""
    db = runs["plain"].db_path
    before = file_sha(db)
    with Store(str(db), "api") as st:
        for q in ("source=%27%3B%20DROP%20TABLE%20records%3B--", "source=%00", "source=" + "A" * 5000):
            assert call(st, "/gaps?" + q)[0] == 404
        assert call(st, "/gaps")[0] == 200
    assert file_sha(db) == before


def test_t6_injected_replay_of_older_epoch_does_not_fill_gap(tmp_path):
    """T6: an authentic epoch-1 frame replayed after the sender moved to epoch 2 is rejected
    as TOO_OLD by C6; C7 keeps the seq LOST and counts one too-old arrival."""
    from owtel.frame import build_unsigned
    from owtel.rx_verify import verify
    key = demo.derive_key(42, "BOILER-01")
    pub = {"BOILER-01": key.public_key()}

    def frame(epoch, seq):
        u = build_unsigned("BOILER-01", epoch, seq, seq, b"{}")
        return u + key.sign(u)

    captured = frame(1, 2)                       # recorded by an attacker, withheld
    db = tmp_path / "t6.db"
    with Store(str(db), "t6", window_path=str(db) + ".w") as st:
        t = 0
        for e, q in [(1, 0), (1, 1), (1, 3), (2, 0), (2, 1)]:
            st.apply(verify(frame(e, q), pub), t)
            t += 1
        assert st.apply(verify(captured, pub), t) == "QUARANTINE"      # replay rejected
    snap = read_snapshot(db)
    rep = analyze(snap.records, snap.too_old)["sources"]["BOILER-01"]
    old = rep["epochs"][0]
    assert [(g["first"], g["last"], g["state"]) for g in old["gaps"]] == [(2, 2, LOST)]
    assert old["too_old_arrivals"] == 1


def test_t8_window_is_explicit_and_echoed(runs):
    """T8: W used by /gaps is the configured receiver window and is echoed in the report;
    a different W changes the states, which is why it must be configured, not guessed."""
    with Store(str(runs["plain"].db_path), "api") as st:
        s64, r64 = route(st, "GET", "/gaps", gap_window=64)
        s8, r8 = route(st, "GET", "/gaps", gap_window=8)
        sd, rd = route(st, "GET", "/gaps")
    assert (s64, s8, sd) == (200, 200, 200)
    assert (r64["window"], r8["window"], rd["window"]) == (64, 8, 64)
    p64 = r64["sources"]["BOILER-01"]["pending"]
    p8 = r8["sources"]["BOILER-01"]["pending"]
    assert p8 < p64


def test_ac12_tampered_store_gives_500(tmp_path):
    """FR-10: invalid stored data -> 500 (same path as T5, listed under AC-12)."""
    db = tmp_path / "ac12.db"
    with Store(str(db), "x") as st:
        pass
    conn = sqlite3.connect(db)
    conn.execute("INSERT INTO records (source, epoch, seq, payload, payload_sha256, received_at,"
                 " run_id) VALUES ('S', 99999999999, 0, x'00', 'h', 0, 'x')")
    conn.commit()
    conn.close()
    with Store(str(db), "x") as st:
        assert call(st, "/gaps")[0] == 500
