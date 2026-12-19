"""Re-run the Week 2 evaluation of an ORIGINAL (uncorrected) AI solution.

Cross-platform version of evaluate_original.sh (works in Windows cmd too).
Usage (from week2/):  python results/evaluate_original.py A   (or B)

1. Checks SHA-256 of tests/eval/eval_tests.py against results/EVAL_SHA256.
2. Exports the start version (tag v0.1-week1, folder week1/) into a temp folder.
3. Drops in ai_logs/week2/solution_<X>_original.py as src/owtel/replay_window.py.
4. Runs ET-1..ET-6 (tests/eval) and DT-1..DT-6 (tests/dev, Week 2 copy without xfail).
"""
import hashlib
import io
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent  # week2/


def check_hash() -> None:
    expected, name = (HERE / "results" / "EVAL_SHA256").read_text().split()
    actual = hashlib.sha256((HERE / name).read_bytes()).hexdigest()
    if actual != expected:
        sys.exit(f"{name}: SHA-256 MISMATCH ({actual})")
    print(f"{name}: OK ({actual[:8]}...{actual[-6:]})")


def export_start(dst: Path) -> Path:
    tar = subprocess.run(
        ["git", "archive", "--format=tar", "v0.1-week1", "week1"],
        cwd=HERE.parent, capture_output=True, check=True,
    ).stdout
    with tarfile.open(fileobj=io.BytesIO(tar)) as t:
        try:
            t.extractall(dst, filter="data")
        except TypeError:  # Python < 3.11.4
            t.extractall(dst)
    return dst / "week1"


def main() -> int:
    if len(sys.argv) != 2 or sys.argv[1] not in ("A", "B"):
        sys.exit("usage: python results/evaluate_original.py A|B")
    x = sys.argv[1]
    check_hash()
    with tempfile.TemporaryDirectory() as tmp:
        p = export_start(Path(tmp))
        shutil.copy(HERE / "ai_logs" / "week2" / f"solution_{x}_original.py",
                    p / "src" / "owtel" / "replay_window.py")
        (p / "tests" / "eval").mkdir(parents=True, exist_ok=True)
        for f in ("eval_tests.py", "__init__.py"):
            shutil.copy(HERE / "tests" / "eval" / f, p / "tests" / "eval" / f)
        shutil.copy(HERE / "tests" / "dev" / "test_replay_window_dev.py",
                    p / "tests" / "dev" / "test_replay_window_dev.py")
        shutil.copy(HERE / "pytest.ini", p / "pytest.ini")
        print(f"Start version v0.1-week1 + solution_{x}_original.py")
        return subprocess.run(
            [sys.executable, "-m", "pytest", "-v", "-p", "no:cacheprovider",
             "tests/eval", "tests/dev"], cwd=p,
        ).returncode


if __name__ == "__main__":
    sys.exit(main())
