"""C7 command-line entry point on the prepared example inputs (examples/)."""
import json
from pathlib import Path

import pytest

from owtel.gap_report import main

EX = Path(__file__).resolve().parents[2] / "examples"


def run(capsys, *argv):
    code = main(list(argv))
    out = capsys.readouterr()
    return code, out.out, out.err


def epoch(report, n):
    return next(e for e in report["sources"]["S"]["epochs"] if e["epoch"] == n)


def test_example_ac05(capsys):
    code, out, _ = run(capsys, "--input", str(EX / "ac05_epoch_change.json"))
    rep = json.loads(out)
    assert code == 0
    assert [(g["first"], g["last"], g["state"]) for g in epoch(rep, 1)["gaps"]] == [(3, 4, "LOST")]
    assert rep["sources"]["S"]["loss_ratio"] == 0.1


@pytest.mark.parametrize("name,state", [("ac03_boundary_lost.json", "LOST"),
                                        ("ac03_boundary_pending.json", "PENDING")])
def test_example_ac03(capsys, name, state):
    code, out, _ = run(capsys, "--input", str(EX / name))
    assert code == 0 and epoch(json.loads(out), 1)["gaps"][0]["state"] == state


def test_example_ac08_and_ac07(capsys):
    _, out, _ = run(capsys, "--input", str(EX / "ac08_huge_jump.json"))
    assert [g["state"] for g in epoch(json.loads(out), 1)["gaps"]] == ["LOST", "PENDING"]
    _, out, _ = run(capsys, "--input", str(EX / "ac07_too_old.json"))
    assert epoch(json.loads(out), 1)["too_old_arrivals"] == 1


def test_example_invalid_row(capsys):
    code, out, err = run(capsys, "--input", str(EX / "ac11a_negative_seq.json"))
    assert code == 1 and out == "" and "row #2" in err


def test_unknown_source_and_bad_usage(capsys):
    code, _, err = run(capsys, "--input", str(EX / "ac02_final_gap.json"), "--source", "NOPE")
    assert code == 3 and "NOPE" in err
    with pytest.raises(SystemExit) as exc:
        main(["--input", str(EX / "ac02_final_gap.json"), "--max-gaps", "0"])
    assert exc.value.code == 2
    with pytest.raises(SystemExit):
        main(["--input", str(EX / "missing.json")])


def test_not_a_database_is_a_usage_error(tmp_path, capsys):
    bad = tmp_path / "not_a_db.sqlite"
    bad.write_text("hello", encoding="utf-8")
    empty = tmp_path / "empty.sqlite"
    empty.write_bytes(b"")
    for f in (bad, empty):
        with pytest.raises(SystemExit) as exc:
            main(["--db", str(f)])
        assert exc.value.code == 2
    assert "cannot read input" in capsys.readouterr().err


GAP_EXAMPLES = sorted(p.name for p in EX.glob("ac*.json")
                      if "records" in json.loads(p.read_text(encoding="utf-8")))


@pytest.mark.parametrize("name", GAP_EXAMPLES)
def test_every_example_runs(capsys, name):
    code, _, _ = run(capsys, "--input", str(EX / name))
    assert code == (1 if name.startswith("ac11") else 0)
