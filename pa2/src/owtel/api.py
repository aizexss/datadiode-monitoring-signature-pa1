"""C5 read-only HTTP API.

    GET /records
    GET /records/{source}/{epoch}/{seq}
    GET /stats
    GET /gaps[?source=<id>&max_gaps=<1..1000>]     (PA2, C7c: gap report)
    GET /quality[?source=<id>&max_findings=<1..1000>]  (PA2 v1.1, C7c: data quality report)

route() is a pure mapping (store, method, path) -> (status, body); it only
reads from the store. serve() / make_server() put it behind http.server.
"""
from __future__ import annotations

import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from .gap_analyzer import GapInputError, analyze
from .gap_reader import read_quality_snapshot, read_snapshot
from .quality_analyzer import analyze_quality
from .store import Store

_UINT = re.compile(r"[0-9]{1,20}")      # ASCII digits only, no sign
_EPOCH_LIMIT = 2**32
_SEQ_LIMIT = 2**64

DEFAULT_WINDOW = 64            # receiver replay window of the project (run_demo.WINDOW_SIZE)
MAX_GAPS_DEFAULT = 100
MAX_GAPS_LIMIT = 1000
_MAX_GAPS = re.compile(r"[0-9]{1,4}")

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


def route(store: Store, method: str, path: str, gap_window: int | None = None) -> tuple[int, dict]:
    """Map a request to (status, JSON-able dict). Never raises."""
    try:
        return _route(store, method, path, gap_window)
    except Exception:
        return 500, {"error": "internal error"}


def _route(store: Store, method: str, path: str,
           gap_window: int | None = None) -> tuple[int, dict]:
    segs = _segments(path)
    if segs is None:
        return _NOT_FOUND

    if segs == ["records"]:
        kind = "list"
    elif segs == ["stats"]:
        kind = "stats"
    elif segs == ["gaps"]:
        kind = "gaps"
    elif segs == ["quality"]:
        kind = "quality"
    elif len(segs) == 4 and segs[0] == "records":
        kind = "record"
    else:
        return _NOT_FOUND

    if method.upper() != "GET":
        return _NOT_ALLOWED

    if kind == "stats":
        return 200, store.stats()

    if kind == "gaps":
        return _gaps(store, path, gap_window)

    if kind == "quality":
        return _gaps(store, path, gap_window, quality=True)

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


def _gaps(store: Store, path: str, gap_window: int | None = None,
          quality: bool = False) -> tuple[int, dict]:
    """C7c: validate the query (FR-10, FR-15), read a snapshot (C7a), analyse it (C7b; with
    quality=True also C7d)."""
    query = parse_qs(urlsplit(path).query, keep_blank_values=True)
    max_gaps = MAX_GAPS_DEFAULT
    limit_name = "max_findings" if quality else "max_gaps"
    if limit_name in query:
        values = query[limit_name]
        if len(values) != 1 or _MAX_GAPS.fullmatch(values[0]) is None \
                or not 1 <= int(values[0]) <= MAX_GAPS_LIMIT:
            return 400, {"error": f"{limit_name} must be an integer 1..{MAX_GAPS_LIMIT}"}
        max_gaps = int(values[0])
    source = None
    if "source" in query:
        if len(query["source"]) != 1:
            return 400, {"error": "source must be given once"}
        source = query["source"][0]
    if store.path == ":memory:":
        return 503, {"error": "gap report needs a database file"}
    # W must equal the receiver's replay window (FR-2, threat T8): an explicit server setting
    # wins; otherwise the store's own window; otherwise the project default 64.
    if gap_window is not None:
        window = gap_window
    elif store.window is not None:
        window = store.window.size
    else:
        window = DEFAULT_WINDOW
    try:
        if quality:
            snap = read_quality_snapshot(store.path)
            report = analyze_quality(snap.samples, snap.too_old, window=window,
                                     max_findings=max_gaps, rejected=snap.rejected)
        else:
            snap = read_snapshot(store.path)
            report = analyze(snap.records, snap.too_old, window=window, max_gaps=max_gaps)
    except GapInputError as exc:          # fail closed: no partial report (FR-9)
        return 500, {"error": "invalid stored record", "detail": str(exc)}
    if source is not None:
        if source not in report["sources"]:
            return 404, {"error": "no stored records for this source"}
        report["sources"] = {source: report["sources"][source]}
    return 200, report


# ------------------------------------------------------------------ server

class _Handler(BaseHTTPRequestHandler):
    server_version = "owtel-api/1"

    def _handle(self, method: str) -> None:
        status, body = route(self.server.store, method, self.path,
                             getattr(self.server, "gap_window", None))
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
                port: int = 8000, gap_window: int | None = None) -> ThreadingHTTPServer:
    """Return an unstarted server. Use port 0 to let the OS pick a free port.

    gap_window (PA2): replay window W used by GET /gaps; set it to the receiver's W.
    """
    server = ThreadingHTTPServer((host, port), _Handler)
    server.daemon_threads = True
    server.store = store
    server.gap_window = gap_window
    return server


def serve(store: Store, host: str = "127.0.0.1", port: int = 8000,
          gap_window: int | None = None) -> None:
    """Serve the read-only API until interrupted."""
    server = make_server(store, host, port, gap_window)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
