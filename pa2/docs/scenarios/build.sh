#!/bin/sh
# Build PA2_Frame_Scenarios.pdf (Russian, landscape A4).
# Values: run_scenarios.py -> scenarios.json; figures and notes: ../img/src/signing.py, scenarios_fig.py.
set -e
cd "$(dirname "$0")"
python3 - <<'PY'
import json, re
notes = json.load(open("notes.json", encoding="utf-8"))
s = open("README.md", encoding="utf-8").read()
s = re.sub(r"NOTE_(\d+)", lambda m: notes[m.group(1)], s)
open("s.build.md", "w", encoding="utf-8").write(s)
PY
pandoc s.build.md -s --embed-resources --css ../report/style.css --css scenarios.css -o s.html --metadata lang=ru
google-chrome --headless --no-sandbox --disable-gpu --no-pdf-header-footer --print-to-pdf=PA2_Frame_Scenarios.pdf s.html >/dev/null 2>&1
rm -f s.html s.build.md
