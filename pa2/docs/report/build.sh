#!/bin/sh
set -e
cd "$(dirname "$0")"
pandoc report.md -s --embed-resources --css style.css --no-highlight -o report.html --metadata lang=en --metadata pagetitle="PA2 Report"
google-chrome --headless --no-sandbox --disable-gpu --no-pdf-header-footer --print-to-pdf=PA2_Report.pdf report.html >/dev/null 2>&1
