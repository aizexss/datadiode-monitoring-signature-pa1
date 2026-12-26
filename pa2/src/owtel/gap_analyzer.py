"""C7b GapAnalyzer: pure gap accounting (PA2 specification §3). Week 3: main scenario.

analyze(records, window) -> report dict. No I/O, no clock.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Iterable

LOST = "LOST"
PENDING = "PENDING"


def _ranges(seqs: list[int]) -> list[tuple[int, int]]:
    """Missing inclusive ranges in [0, max(seqs)] for sorted unique seqs."""
    out, prev = [], -1
    for s in seqs:
        if s > prev + 1:
            out.append((prev + 1, s - 1))
        prev = s
    return out


def analyze(records: Iterable[tuple[str, int, int]], window: int = 64) -> dict:
    by_source: dict[str, dict[int, set[int]]] = defaultdict(lambda: defaultdict(set))
    for source, epoch, seq in records:
        by_source[source][epoch].add(seq)
    sources = {}
    for source in sorted(by_source):
        epochs = by_source[source]
        latest = max(epochs)
        out_epochs = []
        for epoch in sorted(epochs):
            seqs = sorted(epochs[epoch])
            high = seqs[-1]
            threshold = high - window if epoch == latest else high
            gaps, lost, pending = [], 0, 0
            for first, last in _ranges(seqs):
                if last <= threshold:
                    gaps.append({"first": first, "last": last, "count": last - first + 1,
                                 "state": LOST})
                    lost += last - first + 1
                else:
                    gaps.append({"first": first, "last": last, "count": last - first + 1,
                                 "state": PENDING})
                    pending += last - first + 1
            out_epochs.append({"epoch": epoch, "highest_seq": high, "received": len(seqs),
                               "expected": high + 1, "lost": lost, "pending": pending,
                               "loss_ratio": round(lost / (high + 1), 6),
                               "tail_unknown": True, "gaps": gaps})
        lost = sum(e["lost"] for e in out_epochs)
        expected = sum(e["expected"] for e in out_epochs)
        sources[source] = {"lost": lost, "expected": expected,
                           "pending": sum(e["pending"] for e in out_epochs),
                           "loss_ratio": round(lost / expected, 6), "epochs": out_epochs}
    return {"window": window, "sources": sources}
