"""C7b GapAnalyzer: pure gap accounting (PA2 specification §3, ADR-001 option B).

    analyze(records, too_old=(), window=64, max_gaps=100, jump_alert=4096) -> dict

records -- iterable of (source, epoch, seq) of stored (verified, accepted) records
too_old -- iterable of (source, epoch, seq) of authentic frames rejected as TOO_OLD

No I/O, no clock: the same input gives the same report (NFR-1). Missing values are handled as
ranges and never enumerated, so one gap of 2^64 values costs the same as a gap of one (NFR-2).
Standard library only.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Iterable

LOST = "LOST"
PENDING = "PENDING"

_EPOCH_LIMIT = 2 ** 32
_SEQ_LIMIT = 2 ** 64
_MAX_SOURCE_BYTES = 255


class GapInputError(ValueError):
    """A stored row is invalid (FR-9). `index` is its position in the input, `row` the value."""

    def __init__(self, kind: str, index: int, row: object, problem: str) -> None:
        super().__init__(f"invalid {kind} row #{index}: {row!r}: {problem}")
        self.kind = kind
        self.index = index
        self.row = row
        self.problem = problem


def _positive(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{name} must be a positive integer")
    return value


def _check_row(kind: str, index: int, row: object) -> tuple[str, int, int]:
    """FR-9: validate one (source, epoch, seq) row."""
    try:
        source, epoch, seq = row          # type: ignore[misc]
    except (TypeError, ValueError):
        raise GapInputError(kind, index, row, "expected (source, epoch, seq)") from None
    if not isinstance(source, str) or source == "":
        raise GapInputError(kind, index, row, "source must be a non-empty string")
    try:
        if len(source.encode("utf-8")) > _MAX_SOURCE_BYTES:
            raise GapInputError(kind, index, row, "source longer than 255 UTF-8 bytes")
    except UnicodeEncodeError:
        raise GapInputError(kind, index, row, "source is not valid UTF-8") from None
    if isinstance(epoch, bool) or not isinstance(epoch, int) or not 0 <= epoch < _EPOCH_LIMIT:
        raise GapInputError(kind, index, row, "epoch must be an integer in [0, 2^32)")
    if isinstance(seq, bool) or not isinstance(seq, int) or not 0 <= seq < _SEQ_LIMIT:
        raise GapInputError(kind, index, row, "seq must be an integer in [0, 2^64)")
    return source, epoch, seq


def _missing_ranges(seqs: list[int]) -> list[tuple[int, int]]:
    """Missing inclusive ranges in [0, seqs[-1]] for sorted, unique seqs (FR-1)."""
    out: list[tuple[int, int]] = []
    prev = -1
    for s in seqs:
        if s > prev + 1:
            out.append((prev + 1, s - 1))
        prev = s
    return out


def _split(first: int, last: int, threshold: int) -> list[tuple[int, int, str]]:
    """FR-2: values <= threshold are LOST, values above it PENDING; never mix states."""
    if last <= threshold:
        return [(first, last, LOST)]
    if first > threshold:
        return [(first, last, PENDING)]
    return [(first, threshold, LOST), (threshold + 1, last, PENDING)]


def _epoch_report(epoch: int, seqs: list[int], late: set[int], latest: bool,
                  window: int, max_gaps: int, jump_alert: int) -> dict:
    high = seqs[-1]
    # Latest epoch: the replay window still accepts seq > high - window (rule R5).
    # Older epoch: the window rejects every frame of it, so all gaps are final.
    threshold = high - window if latest else high
    stored = set(seqs)
    gaps: list[dict] = []
    total = lost = pending = 0
    for first, last in _missing_ranges(seqs):
        # FR-7 is decided on the whole missing range, before the split at H - W (D2).
        suspicious = last - first + 1 > jump_alert
        for a, b, state in _split(first, last, threshold):
            count = b - a + 1
            total += 1
            if state == LOST:
                lost += count
            else:
                pending += count
            if len(gaps) < max_gaps:                       # FR-8, NFR-3
                gaps.append({"first": a, "last": b, "count": count, "state": state,
                             "suspicious": suspicious})               # FR-7
    too_old_arrivals = sum(1 for s in late if s <= high and s not in stored)   # FR-6
    return {
        "epoch": epoch,
        "highest_seq": high,
        "received": len(seqs),
        "expected": high + 1,
        "lost": lost,
        "pending": pending,
        "loss_ratio": round(lost / (high + 1), 6),                    # FR-3
        "too_old_arrivals": too_old_arrivals,
        "tail_unknown": True,                                          # FR-4
        "gaps": gaps,
        "gaps_total": total,
        "gaps_truncated": total > len(gaps),
    }


def analyze(records: Iterable[tuple[str, int, int]],
            too_old: Iterable[tuple[str, int, int]] = (),
            window: int = 64, max_gaps: int = 100, jump_alert: int = 4096) -> dict:
    """Return the gap report (FR-8) for a snapshot of stored records. Raises GapInputError."""
    window = _positive("window", window)
    max_gaps = _positive("max_gaps", max_gaps)
    jump_alert = _positive("jump_alert", jump_alert)

    stored: dict[str, dict[int, set[int]]] = defaultdict(lambda: defaultdict(set))
    for i, row in enumerate(records):
        source, epoch, seq = _check_row("record", i, row)
        stored[source][epoch].add(seq)                    # duplicates count once (FR-9)
    late: dict[tuple[str, int], set[int]] = defaultdict(set)
    for i, row in enumerate(too_old):
        source, epoch, seq = _check_row("too_old", i, row)
        late[(source, epoch)].add(seq)

    sources: dict[str, dict] = {}
    for source in sorted(stored):
        epochs = stored[source]
        latest = max(epochs)
        reports = [
            _epoch_report(e, sorted(epochs[e]), late.get((source, e), set()), e == latest,
                          window, max_gaps, jump_alert)
            for e in sorted(epochs)
        ]
        lost = sum(r["lost"] for r in reports)
        expected = sum(r["expected"] for r in reports)
        present = set(epochs)
        listed, absent_total = _missing_epochs(present, max_gaps)
        sources[source] = {
            "lost": lost,
            "pending": sum(r["pending"] for r in reports),
            "expected": expected,
            "loss_ratio": round(lost / expected, 6),
            "missing_epochs": listed,                                       # FR-5
            "missing_epochs_total": absent_total,
            "missing_epochs_truncated": absent_total > len(listed),
            "epochs": reports,
        }
    return {"window": window, "max_gaps": max_gaps, "jump_alert": jump_alert,
            "sources": sources}


def _missing_epochs(present: set[int], limit: int) -> tuple[list[int], int]:
    """Lowest `limit` absent epochs between min and max present, and the exact number of
    absent epochs, without enumerating up to 2^32 values (FR-5)."""
    ordered = sorted(present)
    total = ordered[-1] - ordered[0] + 1 - len(ordered)
    out: list[int] = []
    for a, b in zip(ordered, ordered[1:]):
        e = a + 1
        while e < b and len(out) < limit:
            out.append(e)
            e += 1
        if len(out) >= limit:
            break
    return out, total
