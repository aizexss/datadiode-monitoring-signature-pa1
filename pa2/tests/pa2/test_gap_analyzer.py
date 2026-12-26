"""PA2 acceptance checks for C7b GapAnalyzer (specification §6). Week 3: AC-01..AC-04."""
from owtel.gap_analyzer import LOST, PENDING, analyze

S = "S"


def rows(*seq_ranges, epoch=1, source=S):
    out = []
    for r in seq_ranges:
        out += [(source, epoch, s) for s in (r if isinstance(r, range) else [r])]
    return out


def epoch_of(report, epoch=1, source=S):
    return next(e for e in report["sources"][source]["epochs"] if e["epoch"] == epoch)


def test_ac01_no_loss():
    e = epoch_of(analyze(rows(range(0, 10))))
    assert e["gaps"] == []
    assert (e["lost"], e["pending"], e["expected"], e["loss_ratio"]) == (0, 0, 10, 0.0)
    assert e["tail_unknown"] is True


def test_ac02_final_gap():
    e = epoch_of(analyze(rows(range(0, 5), range(6, 101))))
    assert [(g["first"], g["last"], g["count"], g["state"]) for g in e["gaps"]] == [(5, 5, 1, LOST)]
    assert (e["lost"], e["expected"], e["loss_ratio"]) == (1, 101, 0.009901)


def test_ac03_boundary_pending_vs_lost():
    a = epoch_of(analyze(rows(range(0, 10), range(11, 75))))
    assert [(g["first"], g["state"]) for g in a["gaps"]] == [(10, LOST)]
    assert (a["lost"], a["pending"]) == (1, 0)
    b = epoch_of(analyze(rows(range(0, 10), range(11, 74))))
    assert [(g["first"], g["state"]) for g in b["gaps"]] == [(10, PENDING)]
    assert (b["lost"], b["pending"]) == (0, 1)


def test_ac04_first_frames_missing():
    e = epoch_of(analyze(rows(range(3, 81))))
    assert [(g["first"], g["last"], g["count"], g["state"]) for g in e["gaps"]] == [(0, 2, 3, LOST)]
