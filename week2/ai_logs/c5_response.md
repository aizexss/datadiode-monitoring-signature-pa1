# C5 — response of Claude Sonnet 5.5 (prompt 5, sent 2026-12-19 15:54, finished ~15:57)

All three files are below. I haven't run them, since this conversation has no shell. The existing modules are unchanged.

* `route` order: a path that matches one of the three shapes gets the method check first (405), then epoch/seq validation (400), then the lookup (404). An unknown path is always 404, whatever the method. `HEAD` and `OPTIONS` count as "other methods", so they get 405 with `allow: ["GET"]`.
* Path parsing: the query string is ignored, and the source segment is URL-decoded. Epoch and seq must be plain ASCII digits (no sign, no decimal point, at most 20 digits), with epoch < 2^32 and seq < 2^64. Anything else is 400, even if the source is unknown. `/records/` with a trailing slash is 404.
* JSON shapes:
   * `GET /records` returns `{"count", "records": [...]}`.
   * A record has `source`, `epoch`, `seq` (a full unsigned int), `payload`, `payload_encoding`, `payload_sha256`, `received_at` and `run_id`.
   * `payload_encoding` is `"utf-8"` or `"hex"`, so a client can tell which form it got.
   * `GET /stats` returns `store.stats()` unchanged.
* Server: I added `make_server(store, host, port)`, which returns the unstarted server, because the HTTP test needs it. `serve()` wraps it. `route` is the only code that touches the store, and it only calls `records`, `get_record` and `stats`. An unexpected exception becomes a 500 and never escapes.
* Demo run ID and files: `run_id` is `seed<seed>-n<n>`, which is deterministic. The run log is `<runs-dir>/seed<seed>-n<n>.json`, with `--runs-dir` defaulting to `runs`.
* The demo deletes its own database: it removes the existing `--db` file (and any `-journal`, `-wal` or `-shm` file next to it) before starting. A reused file would make every frame a DUPLICATE and break AC-09.
* Randomness: keys come from SHA-256 of `seed` and the component name. Telemetry values come from their own `random.Random` stream, separate from the channel's, so changing the channel profile never changes the generated data. The clock gives `ts_ms = 1_700_000_000_000 + 1000 × (frame index)`, and `received_at` is the 0-based receive counter.
* Run log content: besides what you listed, it also records `reasons`, `frames_sent` and `records`.
* Git commit: `git rev-parse HEAD` runs in the package directory, so it reports the commit of the code, not of the shell's working directory. It does not record whether the tree is dirty.
* Return value: `run_demo()` returns a `DemoResult` with `log`, `send_log`, `log_path` and `db_path`. The tests use it to compare against the TX send log without re-running anything.
* HTTP test: one test starts the real server on port 0 and talks to it with `http.client`. The POST is sent without a body, because the HTTP/1.0 server closes the connection without reading one.

`src/owtel/api.py`

```python
"""C5 read-only HTTP API.

    GET /records
    GET /records/{source}/{epoch}/{seq}
    GET /stats

route() is a pure mapping (store, method, path) -> (status, body); it only
reads from the store. serve() / make_server() put it behind http.server.
"""
from __future__ import annotations

import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit

from .store import Store

_UINT = re.compile(r"[0-9]{1,20}")      # ASCII digits only, no sign
_EPOCH_LIMIT = 2**32
_SEQ_LIMIT = 2**64

_NOT_FOUND = (404, {"error": "not found"})
_NOT_ALLOWED = (405, {"error": "method not allowed", "allow": ["GET"]})


def _parse_uint(text: str, limit: int) -> int | None:
    if _UINT.fullmatch(text) is None:
        return None
    value = int(text)
    return value if value < limit else None


def _record_json(row: dict) -> dict:
    payload: bytes = row["payload"]
    try:
        text, encoding = payload.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        text, encoding = payload.hex(), "hex"
    return {
        "source": row["source"],
        "epoch": row["epoch"],
        "seq": row["seq"],                      # full unsigned integer
        "payload": text,
        "payload_encoding": encoding,
        "payload_sha256": row["payload_sha256"],
        "received_at": row["received_at"],
        "run_id": row["run_id"],
    }


def _segments(path: str) -> list[str] | None:
    try:
        p = urlsplit(path).path             # query string is ignored
    except ValueError:
        return None
    if not p.startswith("/"):
        return None
    return p[1:].split("/")


def route(store: Store, method: str, path: str) -> tuple[int, dict]:
    """Map a request to (status, JSON-able dict). Never raises."""
    try:
        return _route(store, method, path)
    except Exception:
        return 500, {"error": "internal error"}


def _route(store: Store, method: str, path: str) -> tuple[int, dict]:
    segs = _segments(path)
    if segs is None:
        return _NOT_FOUND

    if segs == ["records"]:
        kind = "list"
    elif segs == ["stats"]:
        kind = "stats"
    elif len(segs) == 4 and segs[0] == "records":
        kind = "record"
    else:
        return _NOT_FOUND

    if method.upper() != "GET":
        return _NOT_ALLOWED

    if kind == "stats":
        return 200, store.stats()

    if kind == "list":
        rows = [_record_json(r) for r in store.records()]
        return 200, {"count": len(rows), "records": rows}

    source = unquote(segs[1])
    epoch = _parse_uint(segs[2], _EPOCH_LIMIT)
    seq = _parse_uint(segs[3], _SEQ_LIMIT)
    if epoch is None or seq is None:
        return 400, {"error": "epoch must be an integer in [0, 2^32) and "
                              "seq an integer in [0, 2^64)"}
    row = store.get_record(source, epoch, seq)
    if row is None:
        return 404, {"error": "record not found"}
    return 200, _record_json(row)


# ------------------------------------------------------------------ server

class _Handler(BaseHTTPRequestHandler):
    server_version = "owtel-api/1"

    def _handle(self, method: str) -> None:
        status, body = route(self.server.store, method, self.path)
        data = json.dumps(body, sort_keys=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        if status == 405:
            self.send_header("Allow", "GET")
        self.end_headers()
        if method != "HEAD":
            self.wfile.write(data)

    def do_GET(self) -> None: self._handle("GET")
    def do_HEAD(self) -> None: self._handle("HEAD")
    def do_POST(self) -> None: self._handle("POST")
    def do_PUT(self) -> None: self._handle("PUT")
    def do_PATCH(self) -> None: self._handle("PATCH")
    def do_DELETE(self) -> None: self._handle("DELETE")
    def do_OPTIONS(self) -> None: self._handle("OPTIONS")

    def log_message(self, format: str, *args) -> None:   # keep the console quiet
        pass


def make_server(store: Store, host: str = "127.0.0.1",
                port: int = 8000) -> ThreadingHTTPServer:
    """Return an unstarted server. Use port 0 to let the OS pick a free port."""
    server = ThreadingHTTPServer((host, port), _Handler)
    server.daemon_threads = True
    server.store = store
    return server


def serve(store: Store, host: str = "127.0.0.1", port: int = 8000) -> None:
    """Serve the read-only API until interrupted."""
    server = make_server(store, host, port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
```

`src/owtel/run_demo.py`

```python
"""Seeded end-to-end demo: Packer -> ChannelSim -> verify -> Store.

    python -m owtel.run_demo --seed 42 --n 1500 --db runs/demo.db

Writes <runs-dir>/seed<seed>-n<n>.json. An existing database file at --db is
deleted first, so every run starts from an empty database (needed for AC-09).
"""
from __future__ import annotations

import argparse
import hashlib
import itertools
import json
import platform
import random
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .channel_sim import ChannelSim
from .rx_verify import verify
from .store import Store
from .tx import Packer, SendLogEntry

SOURCES = ("BOILER-01", "TURBINE-01")

# Requirements section 4: default channel profile.
CHANNEL_PROFILE = {"drop": 0.05, "dup": 0.10, "reorder": 0.10,
                   "reorder_depth": 16, "corrupt": 0.05, "forge": 0.05}

BASE_TS_MS = 1_700_000_000_000
TICK_MS = 1000
QUARANTINE_LIMIT = 1000

# (parameter, unit, mean, sigma) per simulated plant component
SIGNALS = {
    "BOILER-01": (("drum_pressure", "MPa", 12.6, 0.15),
                  ("steam_temperature", "C", 540.0, 3.0),
                  ("feedwater_flow", "t/h", 210.0, 4.0)),
    "TURBINE-01": (("shaft_speed", "rpm", 3000.0, 6.0),
                   ("bearing_temperature", "C", 72.0, 1.5),
                   ("vibration", "mm/s", 2.4, 0.2)),
}


@dataclass(frozen=True)
class DemoResult:
    log: dict
    send_log: list[SendLogEntry]
    log_path: Path
    db_path: Path


def derive_key(seed: int, name: str) -> Ed25519PrivateKey:
    """Deterministic Ed25519 key from the seed (prototype only)."""
    material = hashlib.sha256(f"owtel-demo-key|{seed}|{name}".encode("utf-8")).digest()
    return Ed25519PrivateKey.from_private_bytes(material)


def make_payload(rng: random.Random, source: str, i: int) -> bytes:
    parameter, unit, mean, sigma = SIGNALS[source][i % len(SIGNALS[source])]
    record = {"component": source, "parameter": parameter,
              "value": round(rng.gauss(mean, sigma), 3), "unit": unit}
    return json.dumps(record, separators=(",", ":")).encode("utf-8")


def git_commit() -> str:
    try:
        out = subprocess.run(["git", "rev-parse", "HEAD"],
                             cwd=Path(__file__).resolve().parent,
                             capture_output=True, text=True, timeout=10, check=False)
    except (OSError, subprocess.SubprocessError):
        return "unknown"
    commit = out.stdout.strip()
    return commit if out.returncode == 0 and commit else "unknown"


def run_demo(seed: int, n: int, db_path, runs_dir="runs",
             profile: dict | None = None) -> DemoResult:
    if n < 1:
        raise ValueError("n must be >= 1")
    profile = dict(CHANNEL_PROFILE if profile is None else profile)
    run_id = f"seed{seed}-n{n}"
    db_path, runs_dir = Path(db_path), Path(runs_dir)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    runs_dir.mkdir(parents=True, exist_ok=True)
    for suffix in ("", "-journal", "-wal", "-shm"):
        Path(str(db_path) + suffix).unlink(missing_ok=True)

    priv = {s: derive_key(seed, s) for s in SOURCES}
    pub = {s: k.public_key() for s, k in priv.items()}
    attacker = derive_key(seed, "ATTACKER")

    ticks = itertools.count()
    packer = Packer(priv, {}, lambda: BASE_TS_MS + TICK_MS * next(ticks))
    sim = ChannelSim(seed, attacker_key=attacker, **profile)
    telemetry = random.Random(f"owtel-telemetry|{seed}")   # separate from the channel's stream

    received = 0
    with Store(str(db_path), run_id, QUARANTINE_LIMIT) as store:

        def drain() -> None:
            nonlocal received
            while (data := sim.receive()) is not None:
                store.apply(verify(data, pub), received)   # received_at = receive counter
                received += 1

        for i in range(n):
            for source in SOURCES:
                sim.send(packer.pack(source, make_payload(telemetry, source, i)))
                drain()
        sim.flush()
        drain()

        stats = store.stats()
        log = {
            "run_id": run_id,
            "seed": seed,
            "n": n,
            "git_commit": git_commit(),
            "python_version": platform.python_version(),
            "channel_profile": profile,
            "frames_sent": len(packer.send_log),
            "frames_received": received,
            "verdicts": stats["verdicts"],
            "reasons": stats["reasons"],
            "records": len(store.records()),
            "export_sha256": store.export_sha256(),
        }

    log_path = runs_dir / f"seed{seed}-n{n}.json"
    log_path.write_text(json.dumps(log, indent=2, sort_keys=True) + "\n",
                        encoding="utf-8")
    return DemoResult(log, list(packer.send_log), log_path, db_path)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="python -m owtel.run_demo",
        description="Seeded run: Packer -> ChannelSim -> verify -> Store.")
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--n", type=int, default=1500, help="records per source")
    p.add_argument("--db", default="runs/demo.db")
    p.add_argument("--runs-dir", default="runs")
    args = p.parse_args(argv)
    if args.n < 1:
        p.error("--n must be at least 1")

    result = run_demo(args.seed, args.n, args.db, args.runs_dir)
    log = result.log
    print(f"run {log['run_id']}  (commit {log['git_commit'][:12]}, "
          f"Python {log['python_version']})")
    print(f"frames sent {log['frames_sent']}, received {log['frames_received']}")
    print("verdicts: " + ", ".join(f"{k}={v}" for k, v in sorted(log["verdicts"].items())))
    print("reasons:  " + ", ".join(f"{k}={v}" for k, v in sorted(log["reasons"].items())))
    print(f"records {log['records']}, export sha256 {log['export_sha256']}")
    print(f"run log: {result.log_path}   database: {result.db_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
```

`tests/proto/test_api_demo.py`

```python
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
```

Run the tests with `pytest tests/proto/test_api_demo.py`, with `src` on the path as before. The demo itself runs with `python -m owtel.run_demo --seed 42 --n 1500 --db runs/demo.db`.
