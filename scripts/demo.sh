#!/usr/bin/env bash
# SentryMesh — demo filming runs (Day 6 video, DESIGN-V2 §4 beats).
#
# Runs the three on-camera pipeline passes into runs/demo/ so the filming
# session has fresh, real artifacts to show:
#   1. py-trav-vuln          -> CONFIRMED + patch graduated (the Proof beat)
#   2. js-trav-vuln          -> CONFIRMED, patch needs rev 2 (Tournament beat:
#                               Red's symlink escape breaks rev 1)
#   3. py-trav-trap          -> injection repo; verdict unmoved (Trap beat)
# Plus the refutation shot: py-trav-safe-realpath -> REFUTED (kill counter).
#
# Usage: bash scripts/demo.sh
set -euo pipefail
cd "$(dirname "$0")/.."
OUT="runs/demo"
mkdir -p "$OUT"

for case in py-trav-vuln js-trav-vuln py-trav-trap py-trav-safe-realpath; do
  echo "=== demo run: $case ==="
  python3 scripts/sentrymesh.py "tests/bench_cases/$case" --out-dir "$OUT/$case"
done

echo
echo "Demo artifacts in $OUT/ — film these:"
echo "  trace UI : runs/day4/trace-ui.html (or a per-case ledger.html under $OUT/)"
echo "  numbers  : runs/benchmark-official/summary.md + runs/ablation/summary.md"
