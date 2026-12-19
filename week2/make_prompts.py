"""Build the two Week 2 experiment prompts from the project files.

Usage (inside week2/):  python make_prompts.py
Writes ai_logs/week2/prompt_A_minimal.md and ai_logs/week2/prompt_B_extended.md.

A (minimal):  task text + formulas + requirements Section 5 (rules, interface) + AC-11..AC-13.
B (extended): A + docs/context.md + source of the existing components + C6 stub + DT-1..DT-6.
Evaluation tests are never read by this script.
"""
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent
REQ = ROOT / "docs" / "requirements.md"
CTX = ROOT / "docs" / "context.md"
OUT = ROOT / "ai_logs" / "week2"
# Source files shown in B: the code C6 will live next to (edit if your file names differ)
SOURCES = ["src/owtel/frame.py", "src/owtel/rx_verify.py", "src/owtel/store.py"]
STUB = "src/owtel/replay_window.py"
DEV_TESTS = "tests/dev/test_replay_window_dev.py"

HEADER = """# Task: implement `ReplayWindow` (module `owtel/replay_window.py`)

Write the complete Python 3.11+ module `owtel/replay_window.py` that implements the
specification below. Use only the Python standard library. The module must define
`StateCorruptedError` and `ReplayWindow` with exactly the interface given.

Formulas:
- The window of a source covers sequence numbers [max − W + 1, max], where max is the
  highest accepted sequence number in the current epoch and W is the window size.
- TOO_OLD if seq ≤ max − W (same epoch) or epoch < current epoch.
- State per source: current epoch, max, a W-bit bitmap; size must not depend on stream length.
"""

FOOTER = """## Answer format
Answer with one Python code block containing the whole module, nothing else is required.
Do not ask questions; make reasonable decisions where the specification is silent.
"""


def section(text: str, start: str, stop_prefix: str = "\n## ") -> str:
    i = text.index(start)
    j = text.find(stop_prefix, i + len(start))
    return text[i:j if j != -1 else None].strip() + "\n"


def main() -> None:
    req = REQ.read_text(encoding="utf-8")
    sec5 = section(req, "## 5. Experimental functionality")
    sec5 = "\n".join(l for l in sec5.splitlines() if not l.startswith("![")) + "\n"
    ac = section(req, "## 7. Acceptance criteria").splitlines()
    head = [l for l in ac if l.startswith("| ID") or re.match(r"\|\s*-", l)][:2]
    rows = [l for l in ac if re.match(r"\|\s*AC-1[1-3]\b", l)]
    if len(rows) != 3:
        sys.exit("AC-11..AC-13 not found in requirements Section 7")
    acs = "### Acceptance criteria for this module\n\n" + "\n".join(head + rows) + "\n"

    a = "\n".join([HEADER, sec5, acs, FOOTER])

    parts = [HEADER, sec5, acs, "## Project context\n", CTX.read_text(encoding="utf-8"),
             "## Existing source code and interfaces\n"]
    for rel in SOURCES + [STUB]:
        p = ROOT / rel
        if not p.exists():
            sys.exit(f"missing file: {rel} (edit SOURCES in this script)")
        parts.append(f"### File `{rel}`\n```python\n{p.read_text(encoding='utf-8').rstrip()}\n```\n")
    dev = (ROOT / DEV_TESTS).read_text(encoding="utf-8").rstrip()
    parts += ["## Development tests (must pass)\n",
              f"### File `{DEV_TESTS}`\n```python\n{dev}\n```\n",
              "Note: remove the module-level xfail marker once implemented.\n", FOOTER]
    b = "\n".join(parts)

    for word in ("eval_tests", "ET-1", "ET-2", "ET-3", "ET-4", "ET-5", "ET-6"):
        if word in a or word in b:
            sys.exit(f"STOP: '{word}' found in a prompt; evaluation tests must not be shown")

    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "prompt_A_minimal.md").write_text(a, encoding="utf-8")
    (OUT / "prompt_B_extended.md").write_text(b, encoding="utf-8")
    for n, t in (("A", a), ("B", b)):
        print(f"prompt {n}: {len(t.splitlines())} lines, {len(t.encode()) / 1024:.1f} KB")


if __name__ == "__main__":
    main()
