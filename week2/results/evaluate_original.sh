#!/usr/bin/env bash
# Re-run the Week 2 evaluation of an ORIGINAL (uncorrected) AI solution.
# Usage (from week2/): results/evaluate_original.sh A|B
# Takes the start version (tag v0.1-week1, folder week1/), drops in
# ai_logs/week2/solution_<X>_original.py as src/owtel/replay_window.py and runs
# ET-1..ET-6 (tests/eval) and DT-1..DT-6 (tests/dev, Week 2 copy without xfail).
set -euo pipefail
X="${1:?usage: $0 A|B}"
HERE="$(cd "$(dirname "$0")/.." && pwd)"
cd "$HERE"
sha256sum -c results/EVAL_SHA256
TMP="$(mktemp -d)"
git worktree add -q --detach "$TMP" v0.1-week1
trap 'git worktree remove --force "$TMP"' EXIT
P="$TMP/week1"
cp "ai_logs/week2/solution_${X}_original.py" "$P/src/owtel/replay_window.py"
mkdir -p "$P/tests/eval"
cp tests/eval/eval_tests.py tests/eval/__init__.py "$P/tests/eval/"
cp tests/dev/test_replay_window_dev.py "$P/tests/dev/"
cp pytest.ini "$P/"
cd "$P"
python3 -m pytest -v -p no:cacheprovider tests/eval tests/dev
