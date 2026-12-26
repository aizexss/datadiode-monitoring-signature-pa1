#!/bin/sh
# Build PA2_Report.pdf: splices the PA2 rows of ../devlog.md into Appendix A, then pandoc -> Chrome PDF.
set -e
cd "$(dirname "$0")"
python3 - <<'PY'
src = open("report.md", encoding="utf-8").read()
log = open("../devlog.md", encoding="utf-8").read()
part = log[log.index("### PA2"):]
lines = part.splitlines()
start = next(i for i, l in enumerate(lines) if l.startswith("| # |"))
note = next(l for l in lines if l.startswith("Operator note"))
table = "\n".join(l for l in lines[start:] if l.startswith("|"))
open("report.build.md", "w", encoding="utf-8").write(src.replace("DEVLOG_ROWS", note + "\n\n" + table))
PY
pandoc report.build.md -s --embed-resources --css style.css --no-highlight -o report.html --metadata lang=en --metadata pagetitle="PA2 Report"
google-chrome --headless --no-sandbox --disable-gpu --no-pdf-header-footer --print-to-pdf=PA2_Report.pdf report.html >/dev/null 2>&1
pandoc PA2_Defence_Script.md -s --embed-resources --css style.css -o defence.html --metadata pagetitle="PA2 Defence"
google-chrome --headless --no-sandbox --disable-gpu --no-pdf-header-footer --print-to-pdf=PA2_Defence_Script.pdf defence.html >/dev/null 2>&1
rm -f report.html defence.html report.build.md
