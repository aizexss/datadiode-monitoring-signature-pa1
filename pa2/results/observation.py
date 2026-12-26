"""Stage 1 observation: which records of the PA1 demo never reached the database, and why.

    python results/observation.py            # writes results/observation.txt

Re-runs the unchanged PA1 demo (seed 42, n 1500), compares the sender's send log with the
stored records and uses the channel's own event log to name the cause of every missing record.
"""
from __future__ import annotations

import collections
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from owtel import run_demo as demo          # noqa: E402
from owtel.channel_sim import ChannelSim    # noqa: E402
from owtel.store import Store               # noqa: E402

events: list = []
_orig_init = ChannelSim.__init__


def _capture(self, *a, **kw):              # keep a handle on the channel's event list
    _orig_init(self, *a, **kw)
    events.append(self.events)


def main() -> int:
    ChannelSim.__init__ = _capture
    tmp = Path(tempfile.mkdtemp())
    try:
        res = demo.run_demo(42, 1500, tmp / "demo.db", tmp)
    finally:
        ChannelSim.__init__ = _orig_init
    by_index = collections.defaultdict(set)
    for ev in events[0]:
        by_index[ev.index].add(ev.action)
    with Store(str(res.db_path), "observation") as st:
        stored = {(r["source"], r["epoch"], r["seq"]) for r in st.records()}
    lines = [f"PA1 demo seed 42, n 1500 (export sha256 {res.log['export_sha256']})",
             f"frames sent {res.log['frames_sent']}, records stored {len(stored)}"]
    causes = collections.Counter()
    per_source = collections.defaultdict(list)
    for i, e in enumerate(res.send_log):
        key = (e.source, e.epoch, e.seq)
        if key in stored:
            continue
        acts = by_index[i]
        cause = ("DROP" if "DROP" in acts else
                 "CORRUPT (quarantined, no clean copy)" if "CORRUPT" in acts else "other")
        causes[cause] += 1
        per_source[e.source].append(e.seq)
    lines.append(f"missing records {sum(causes.values())}: " +
                 ", ".join(f"{k} {v}" for k, v in sorted(causes.items())))
    for s, seqs in sorted(per_source.items()):
        lines.append(f"  {s}: {len(seqs)} missing, first {seqs[:8]}")
    lines.append("The receiver's /stats shows none of this: only counts of accepted and rejected frames.")
    out = ROOT / "results" / "observation.txt"
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(out.read_text(encoding="utf-8"), end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
