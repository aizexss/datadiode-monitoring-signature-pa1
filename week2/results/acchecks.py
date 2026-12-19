"""Additional Week 2 checks of a ReplayWindow implementation (beyond ET/DT).

Usage (from week2/): PYTHONPATH=<project>/src python3 results/acchecks.py
Prints a dict: differential test against an exact oracle, AC-11 on the seed-42
demo stream, AC-12 state size over stream lengths, AC-13 split points, and
robustness of load() against single-bit corruptions of a saved file.
Verification tooling written by Claude Opus 5.5.
"""
import os
import random
import tempfile

from owtel.replay_window import ReplayWindow, StateCorruptedError
from owtel.run_demo import run_demo
from owtel.store import Store


def oracle(seen, cur, W, src, ep, sq):
    if src not in cur:
        return "NEW"
    e, m = cur[src]
    if ep > e:
        return "NEW"
    if ep < e:
        return "TOO_OLD"
    if sq > m:
        return "NEW"
    if sq <= m - W:
        return "TOO_OLD"
    return "DUPLICATE" if (src, ep, sq) in seen else "NEW"


def differential():
    mism, too_old_mark = 0, 0
    for W in (1, 8, 64, 100):
        rng = random.Random(W)
        for trial in range(100):
            w, seen, cur = ReplayWindow(W), set(), {}
            base = 2**64 - 1000 if trial % 3 == 0 else 0
            for _ in range(200):
                src = rng.choice("ABC")
                ep = rng.randint(0, 3)
                sq = base + rng.randint(0, min(999, 3 * W + 20))
                o, d = oracle(seen, cur, W, src, ep, sq), w.check(src, ep, sq)
                mism += d != o
                if o == "NEW":
                    w.mark(src, ep, sq)
                    seen.add((src, ep, sq))
                    if src not in cur or ep > cur[src][0] or sq > cur[src][1]:
                        cur[src] = (ep, sq)
                elif o == "TOO_OLD":
                    try:
                        w.mark(src, ep, sq)
                        too_old_mark += 1
                    except ValueError:
                        pass
    return mism, too_old_mark


def ac11():
    d = tempfile.mkdtemp()
    res = run_demo(42, 1500, os.path.join(d, "demo.db"), d)
    with Store(str(res.db_path), res.log["run_id"]) as st:
        log = [e for e in st.decision_log() if e["verdict"] in ("FORWARD", "DUPLICATE", "CONFLICT")]
    w, accepted, mm, checked = ReplayWindow(64), set(), 0, 0
    for e in log:
        k = (e["source"], e["epoch"], e["seq"])
        v = w.check(*k)
        if v != "TOO_OLD":
            checked += 1
            mm += (v == "NEW") != (k not in accepted)
        if k not in accepted:
            accepted.add(k)
            if v == "NEW":
                w.mark(*k)
    return mm, checked


def ac12():
    sizes = []
    for n in (1_000, 10_000, 100_000):
        w = ReplayWindow(64)
        for i in range(n):
            w.mark("BOILER-01" if i % 2 else "TURBINE-01", 1, i // 2)
        sizes.append(w.state_size_bytes())
    return sizes


def ac13():
    rng = random.Random(5)
    stream = [("BOILER-01", 1, rng.randint(0, 300)) for _ in range(500)]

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
        a = run(w, stream[:k])
        p = os.path.join(tempfile.mkdtemp(), "state")
        w.save(p)
        if a + run(ReplayWindow.load(p, 64), stream[k:]) != full:
            return False
    return True


def corruption():
    w = ReplayWindow(64)
    for i in range(50):
        w.mark("BOILER-01", 1, i)
        w.mark("TURBINE-01", 2, i * 3)
    p = os.path.join(tempfile.mkdtemp(), "state")
    w.save(p)
    raw = open(p, "rb").read()
    silent, wrong = 0, set()
    for i in range(len(raw)):
        for bit in (0, 7):
            b = bytearray(raw)
            b[i] ^= 1 << bit
            open(p, "wb").write(bytes(b))
            try:
                ReplayWindow.load(p, 64)
                silent += 1
            except StateCorruptedError:
                pass
            except Exception as exc:
                wrong.add(type(exc).__name__)
    return len(raw), silent, sorted(wrong)


if __name__ == "__main__":
    print({"differential_mismatches_and_too_old_marks": differential(),
           "AC11_mismatches_checked": ac11(),
           "AC12_sizes_1e3_1e4_1e5": ac12(),
           "AC13_identical": ac13(),
           "corruption_filebytes_silent_wrongexc": corruption()})
