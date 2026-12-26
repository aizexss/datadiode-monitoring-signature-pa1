"""PA2 acceptance checks AC-01..AC-11 for C7b GapAnalyzer (specification §6)."""
import json
import random
import time

import pytest

from owtel.gap_analyzer import LOST, PENDING, GapInputError, analyze

S = "S"
TOP = 2 ** 64 - 1


def rows(*parts, epoch=1, source=S):
    out = []
    for r in parts:
        out += [(source, epoch, s) for s in (r if isinstance(r, range) else [r])]
    return out


def epoch_of(report, epoch=1, source=S):
    return next(e for e in report["sources"][source]["epochs"] if e["epoch"] == epoch)


def gaps(e):
    return [(g["first"], g["last"], g["count"], g["state"]) for g in e["gaps"]]


def test_ac01_no_loss():
    e = epoch_of(analyze(rows(range(0, 10))))
    assert e["gaps"] == [] and e["gaps_total"] == 0
    assert (e["lost"], e["pending"], e["expected"], e["loss_ratio"]) == (0, 0, 10, 0.0)
    assert e["tail_unknown"] is True


def test_ac02_final_gap():
    e = epoch_of(analyze(rows(range(0, 5), range(6, 101))))
    assert gaps(e) == [(5, 5, 1, LOST)]
    assert (e["lost"], e["expected"], e["loss_ratio"]) == (1, 101, 0.009901)


def test_ac03_boundary_pending_vs_lost():
    a = epoch_of(analyze(rows(range(0, 10), range(11, 75))))      # H - W = 10
    assert gaps(a) == [(10, 10, 1, LOST)] and (a["lost"], a["pending"]) == (1, 0)
    b = epoch_of(analyze(rows(range(0, 10), range(11, 74))))      # H - W = 9
    assert gaps(b) == [(10, 10, 1, PENDING)] and (b["lost"], b["pending"]) == (0, 1)


def test_ac04_first_frames_missing():
    assert gaps(epoch_of(analyze(rows(range(3, 81))))) == [(0, 2, 3, LOST)]


def test_ac05_epoch_change():
    r = analyze(rows(0, 1, 2, range(5, 10), epoch=1) + rows(range(0, 10), epoch=2))
    assert gaps(epoch_of(r, 1)) == [(3, 4, 2, LOST)]     # older epoch: final although within W
    assert gaps(epoch_of(r, 2)) == []
    s = r["sources"][S]
    assert (s["lost"], s["expected"], s["loss_ratio"]) == (2, 20, 0.1)


def test_ac06_missing_epoch():
    s = analyze(rows(range(0, 5), epoch=1) + rows(range(0, 5), epoch=3))["sources"][S]
    assert s["missing_epochs"] == [2]
    assert (s["expected"], s["lost"]) == (10, 0)


def test_ac07_arrived_too_late():
    e = epoch_of(analyze(rows(range(0, 3), range(4, 81)), too_old=[(S, 1, 3)]))
    assert gaps(e) == [(3, 3, 1, LOST)] and e["too_old_arrivals"] == 1


def test_ac08_huge_jump():
    t0 = time.perf_counter()
    e = epoch_of(analyze(rows(0, TOP)))
    elapsed = time.perf_counter() - t0
    assert gaps(e) == [(1, TOP - 64, TOP - 64, LOST), (TOP - 63, TOP - 1, 63, PENDING)]
    assert [g["suspicious"] for g in e["gaps"]] == [True, True]   # one missing range (FR-7, D2)
    assert (e["lost"], e["pending"]) == (2 ** 64 - 65, 63)
    assert elapsed < 1.0


def test_ac09_bounded_output():
    e = epoch_of(analyze(rows(range(0, 4001, 2)), max_gaps=100))
    assert len(e["gaps"]) == 100
    assert gaps(e)[0][:2] == (1, 1) and gaps(e)[-1][:2] == (199, 199)
    assert e["gaps_total"] == 2000 and e["gaps_truncated"] is True
    assert e["lost"] + e["pending"] == 2000


def test_ac10_reproducible_and_order_independent():
    base = rows(0, 1, 2, range(5, 10), epoch=1) + rows(range(0, 10), epoch=2)
    expected = json.dumps(analyze(sorted(base)), sort_keys=True)
    rng = random.Random(7)
    for _ in range(5):
        shuffled = base + [base[3]]                          # one duplicated row
        rng.shuffle(shuffled)
        assert json.dumps(analyze(shuffled), sort_keys=True) == expected


@pytest.mark.parametrize("bad", [
    (S, 1, -1), (S, 1, 2 ** 64), (S, 2 ** 32, 0), ("", 1, 0), (S, 1, "5"),
    (S, 1, True), (S, 1), None, ("x" * 256, 1, 0),
])
def test_ac11_invalid_rows_fail_closed(bad):
    with pytest.raises(GapInputError) as exc:
        analyze(rows(0, 1, 2) + [bad] + rows(5))
    assert exc.value.index == 3 and exc.value.row == bad
    assert "row #3" in str(exc.value)


@pytest.mark.parametrize("kw", [{"window": 0}, {"max_gaps": 0}, {"jump_alert": 0},
                                {"window": True}, {"window": 1.5}])
def test_ac11_invalid_parameters(kw):
    with pytest.raises(ValueError):
        analyze(rows(0), **kw)


def test_invalid_too_old_row_is_rejected():
    with pytest.raises(GapInputError) as exc:
        analyze(rows(0, 2), too_old=[(S, 1, -5)])
    assert exc.value.kind == "too_old"


def test_too_old_outside_gaps_not_counted():
    # TOO_OLD for a stored seq, for a seq after H and for an unknown epoch: not "arrivals"
    e = epoch_of(analyze(rows(range(0, 100)), too_old=[(S, 1, 5), (S, 1, 500), (S, 9, 1)]))
    assert e["too_old_arrivals"] == 0


def test_empty_input_gives_empty_report():
    assert analyze([])["sources"] == {}


def test_ac06b_missing_epochs_bounded_with_exact_total():
    s = analyze(rows(0, epoch=0) + rows(0, epoch=2 ** 32 - 1), max_gaps=3)["sources"][S]
    assert s["missing_epochs"] == [1, 2, 3]
    assert s["missing_epochs_total"] == 2 ** 32 - 2 and s["missing_epochs_truncated"] is True


def test_ac06_total_without_truncation():
    s = analyze(rows(range(0, 5), epoch=1) + rows(range(0, 5), epoch=3))["sources"][S]
    assert (s["missing_epochs_total"], s["missing_epochs_truncated"]) == (1, False)


def test_ac08b_jump_alert_boundary():
    # missing range of exactly jump_alert values: not suspicious; one more: suspicious
    e = epoch_of(analyze(rows(0, 4097)))                       # missing 1..4096 = 4096 values
    assert {g["suspicious"] for g in e["gaps"]} == {False}
    e = epoch_of(analyze(rows(0, 4098)))                       # 4097 values
    assert {g["suspicious"] for g in e["gaps"]} == {True}


def test_ac08b_suspicious_decided_before_split():
    # D2: 4101 missing values split into LOST 4038 + PENDING 63; both belong to one range
    e = epoch_of(analyze(rows(0, 4102)))
    assert [(g["count"], g["state"], g["suspicious"]) for g in e["gaps"]] == [
        (4038, LOST, True), (63, PENDING, True)]
