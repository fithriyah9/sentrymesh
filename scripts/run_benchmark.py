#!/usr/bin/env python3
"""Validation Benchmark runner (Day 5 harness; Day 6 runs it officially).

    python3 scripts/run_benchmark.py [--cases ID ...] [--out-dir DIR]
                                     [--corpus-dir DIR] [--work-root DIR]

Runs the full SentryMesh pipeline over every labelled case in the
benchmark corpus and writes results.json + summary.md with precision,
recall, verdict accuracy, decided rate and wall times — real harness
output only; the numbers are whatever the run produces.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sentrymesh.benchmark import render_summary_md, run_benchmark


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--corpus-dir", type=Path,
                    default=REPO_ROOT / "tests" / "bench_cases")
    ap.add_argument("--cases", nargs="*", default=None,
                    help="subset of case ids (default: whole corpus)")
    ap.add_argument("--work-root", type=Path,
                    default=REPO_ROOT.parent / "workspaces" / "benchmark")
    ap.add_argument("--out-dir", type=Path, default=REPO_ROOT / "runs" / "benchmark")
    ap.add_argument("--title", default="Validation Benchmark — dry run (Day 5)",
                    help="summary title (Day 6 official run passes its own)")
    args = ap.parse_args()

    doc = run_benchmark(args.corpus_dir, args.work_root, args.out_dir, args.cases)
    doc["job_id"] = f"benchmark-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
    doc["timestamp_utc"] = datetime.now(timezone.utc).isoformat()
    args.out_dir.mkdir(parents=True, exist_ok=True)
    (args.out_dir / "results.json").write_text(json.dumps(doc, indent=2) + "\n")
    (REPO_ROOT / "runs" / "benchmark-results.json").write_text(json.dumps(doc, indent=2) + "\n")
    (args.out_dir / "summary.md").write_text(render_summary_md(doc, args.title))

    t = doc["totals"]
    pct = lambda v: f"{v:.0%}" if v is not None else "n/a"
    print(f"cases: {t['cases']}  claims: {t['claims']}  "
          f"confirmed={t['confirmed']} refuted={t['refuted']} unresolved={t['unresolved']}")
    print(f"precision={pct(t['precision'])} recall={pct(t['recall'])} "
          f"verdict_accuracy={pct(t['verdict_accuracy'])} decided_rate={pct(t['decided_rate'])}")
    print(f"injection detected: {t['injection_cases_detected']}/{t['injection_cases_expected']}  "
          f"patches graduated: {t['patches_graduated']}  wall: {t['wall_time_s_total']}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
