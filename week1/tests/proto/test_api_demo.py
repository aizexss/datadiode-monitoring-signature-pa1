import hashlib
import http.client
import json
import threading

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from owtel.api import make_server, route
from owtel.frame import build_unsigned
from owtel.rx_verify import verify
from owtel.run_demo import main, run_demo
from owtel.store import Store

SRC = "BOILER-01"
N = 150          # records per source: small, so the tests run fast

KEY = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"api-test").digest())
PUB = {SRC: KEY.public_key()}


def demo(tmp_path, name, seed=42, n=N):
    return run_demo(seed=seed, n=n, db_path=tmp_path / f"{name}.db",
                    runs_dir=tmp_path / f"runs-{name}")


def apply_frame(store, seq, payload, t=0):
    unsigned = build_unsigned(SRC, 1, seq, 0, payload)
    return store.apply(verify(unsigned + KEY.sign(unsigned), PUB), t)


@pytest.fixture
def demo_run(tmp_path):
    result = demo(tmp_path, "main")
    store = Store(str(result.db_path), result.log["run_id"])
    yield result, store
    store.close()


@pytest.fixture
def empty_store():
    s = Store(":memory:", "r-empty")
    yield s
    s.close()


# ------------------------------------------------------------------ AC-07

def test_ac07_stats_total_equals_decision_log(demo_run):
    result, store = demo_run
    status, body = route(store, "GET", "/stats")
    assert status == 200
    assert body["total"] == len(store.decision_log()) == result.log["frames_received"] > 0
    assert sum(body["verdicts"].values()) == body["total"]
    assert sum(s["total"] for s in body["sources"].values()) == body["total"]
    assert {"FORWARD", "DUPLICATE", "QUARANTINE"} <= set(body["verdicts"])
    assert body["run_id"] == result.log["run_id"]
    assert result.log["verdicts"] == body["verdicts"]


# ------------------------------------------------------------------ AC-08

def test_ac08_no_record_outside_the_send_log(demo_run):
    result, store = demo_run
    sent = {(e.source, e.epoch, e.seq, e.payload_sha256) for e in result.send_log}
    assert len(sent) == 2 * N

    rows = store.records()
    assert len(rows) > 0
    stray = [r for r in rows
             if (r["source"], r["epoch"], r["seq"], r["payload_sha256"]) not in sent]
    assert stray == []

    status, body = route(store, "GET", "/records")      # the same check through the API
    assert status == 200 and body["count"] == len(rows)
    assert all((r["source"], r["epoch"], r["seq"], r["payload_sha256"]) in sent
               for r in body["records"])


# ------------------------------------------------------------------ AC-09

def test_ac09_same_seed_same_result(tmp_path):
    a, b = demo(tmp_path, "a"), demo(tmp_path, "b")
    assert a.log["verdicts"] == b.log["verdicts"]
    assert a.log["export_sha256"] == b.log["export_sha256"]
    assert a.log == b.log
    assert json.loads(a.log_path.read_text()) == a.log
    assert json.loads(b.log_path.read_text()) == json.loads(a.log_path.read_text())


def test_ac09_different_seed_different_hash(tmp_path):
    a, c = demo(tmp_path, "a"), demo(tmp_path, "c", seed=43)
    assert c.log["seed"] == 43 and c.log["run_id"] != a.log["run_id"]
    assert c.log["export_sha256"] != a.log["export_sha256"]


def test_rerun_into_the_same_database_starts_fresh(tmp_path):
    first = demo(tmp_path, "same")
    second = demo(tmp_path, "same")
    assert second.log == first.log                      # not all DUPLICATE


def test_run_log_fields(tmp_path):
    log = demo(tmp_path, "f").log
    for field in ("run_id", "seed", "n", "git_commit", "python_version",
                  "channel_profile", "verdicts", "frames_received", "export_sha256"):
        assert field in log
    assert log["git_commit"]
    assert log["channel_profile"] == {"drop": 0.05, "dup": 0.10, "reorder": 0.10,
                                      "reorder_depth": 16, "corrupt": 0.05,
                                      "forge": 0.05}
    assert log["frames_sent"] == 2 * N


def test_cli_main(tmp_path, capsys):
    rc = main(["--seed", "7", "--n", "20", "--db", str(tmp_path / "d" / "x.db"),
               "--runs-dir", str(tmp_path / "r")])
    assert rc == 0
    assert "seed7-n20" in capsys.readouterr().out
    log = json.loads((tmp_path / "r" / "seed7-n20.json").read_text())
    assert (log["seed"], log["n"]) == (7, 20)
    assert (tmp_path / "d" / "x.db").exists()


# ------------------------------------------------------- 405 / 404 / 400

@pytest.mark.parametrize("path", ["/records", "/stats", "/records/BOILER-01/1/0"])
@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"])
def test_other_methods_are_405(empty_store, method, path):
    status, body = route(empty_store, method, path)
    assert status == 405 and body["allow"] == ["GET"]
    assert empty_store.records() == [] and empty_store.decision_log() == []


@pytest.mark.parametrize("path", ["", "/", "/nope", "/records/BOILER-01",
                                  "/records/BOILER-01/1", "/records/BOILER-01/1/0/x",
                                  "/stats/x", "/Records", "records"])
def test_unknown_paths_are_404(empty_store, path):
    assert route(empty_store, "GET", path)[0] == 404
    assert route(empty_store, "POST", path)[0] == 404   # unknown path beats method


def test_missing_record_is_404(empty_store):
    assert route(empty_store, "GET", "/records/BOILER-01/1/0")[0] == 404
    assert route(empty_store, "GET", "/records/NOPE/1/0")[0] == 404
    # the largest legal epoch and seq are valid numbers, so 404 and not 400
    assert route(empty_store, "GET", f"/records/{SRC}/{2**32 - 1}/{2**64 - 1}")[0] == 404


@pytest.mark.parametrize("epoch,seq", [
    ("x", "0"), ("-1", "0"), ("1.5", "0"), ("", "0"), ("+1", "0"),
    ("\u0661", "0"),                                    # non-ASCII digit
    ("1", "-1"), ("1", "abc"), ("1", ""), ("1", "0x10"),
    (str(2**32), "0"), ("1", str(2**64)),
])
def test_bad_epoch_or_seq_is_400(empty_store, epoch, seq):
    status, body = route(empty_store, "GET", f"/records/{SRC}/{epoch}/{seq}")
    assert status == 400 and "error" in body


# ----------------------------------------------------------------- lookup

def test_record_lookup(demo_run):
    _, store = demo_run
    row = store.records()[0]
    status, body = route(store, "GET",
                         f"/records/{row['source']}/{row['epoch']}/{row['seq']}")
    assert status == 200
    assert (body["source"], body["epoch"], body["seq"]) == (
        row["source"], row["epoch"], row["seq"])
    assert body["payload_encoding"] == "utf-8"
    assert body["payload"] == row["payload"].decode("utf-8")
    assert json.loads(body["payload"])["component"] == row["source"]
    assert body["payload_sha256"] == hashlib.sha256(row["payload"]).hexdigest()
    assert body["run_id"] == row["run_id"]
    assert isinstance(body["received_at"], int)


def test_query_string_is_ignored(demo_run):
    _, store = demo_run
    row = store.records()[0]
    path = f"/records/{row['source']}/{row['epoch']}/{row['seq']}?pretty=1"
    assert route(store, "GET", path)[0] == 200
    assert route(store, "GET", "/stats?x=1")[0] == 200


def test_seq_is_returned_as_full_unsigned_integer(empty_store):
    top = 2**64 - 1
    assert apply_frame(empty_store, top, b'{"v":1}') == "FORWARD"
    status, body = route(empty_store, "GET", f"/records/{SRC}/1/{top}")
    assert status == 200 and body["seq"] == top
    assert json.loads(json.dumps(body))["seq"] == top
    assert route(empty_store, "GET", f"/records/{SRC}/1/{2**63}")[0] == 404


def test_non_utf8_payload_is_hex(empty_store):
    assert apply_frame(empty_store, 0, b"\xff\x00\xfe") == "FORWARD"
    status, body = route(empty_store, "GET", f"/records/{SRC}/1/0")
    assert status == 200
    assert (body["payload"], body["payload_encoding"]) == ("ff00fe", "hex")


def test_api_calls_do_not_change_the_store(demo_run):
    _, store = demo_run
    before = (store.records(), store.decision_log(), store.conflicts())
    for method in ("GET", "POST", "DELETE"):
        for path in ("/records", "/stats", f"/records/{SRC}/1/0"):
            route(store, method, path)
    assert (store.records(), store.decision_log(), store.conflicts()) == before


# ------------------------------------------------------------ real server

def test_http_server_is_read_only(demo_run):
    _, store = demo_run
    server = make_server(store, "127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]

    def request(method, path):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        try:
            conn.request(method, path)
            resp = conn.getresponse()
            return resp.status, resp.getheader("Allow"), resp.read()
        finally:
            conn.close()

    try:
        status, _, raw = request("GET", "/stats")
        assert status == 200
        assert json.loads(raw)["total"] == len(store.decision_log())

        status, allow, _ = request("POST", "/records")
        assert (status, allow) == (405, "GET")
        assert request("GET", "/nope")[0] == 404
        assert request("GET", f"/records/{SRC}/x/0")[0] == 400
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
