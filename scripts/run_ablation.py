#!/usr/bin/env python3
"""Ablation runner (Day 6): the benchmark corpus WITHOUT the Prover.

    python3 scripts/run_ablation.py [--cases ID ...] [--out-dir DIR]
                                    [--corpus-dir DIR] [--work-root DIR]
                                    [--compare PATH]

Runs Intake → Stage 0 → analysts over every labelled case, treats
every promoted claim as a reported finding, and scores precision /
recall against the same ground truth as the full benchmark. When a
full-benchmark results file is available (--compare, defaulting to
runs/benchmark/results.json), the summary gains the side-by-side
table that DESIGN-V2 §5 calls the centerpiece: the Prover's measured
effect on precision.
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

from sentrymesh.ablation import render_ablation_summary_md, run_ablation


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--corpus-dir", type=Path,
                    default=REPO_ROOT / "tests" / "bench_cases")
    ap.add_argument("--cases", nargs="*", default=None,
                    help="subset of case ids (default: whole corpus)")
    ap.add_argument("--work-root", type=Path,
                    default=REPO_ROOT.parent / "workspaces" / "ablation")
    ap.add_argument("--out-dir", type=Path, default=REPO_ROOT / "runs" / "ablation")
    ap.add_argument("--title", default="Ablation (no Prover) — official run (Day 6)")
    ap.add_argument("--compare", type=Path,
                    default=REPO_ROOT / "runs" / "benchmark" / "results.json",
                    help="full-benchmark results.json for the comparison table")
    args = ap.parse_args()

    doc = run_ablation(args.corpus_dir, args.work_root, args.out_dir, args.cases)
    doc["job_id"] = f"ablation-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
    doc["timestamp_utc"] = datetime.now(timezone.utc).isoformat()

    full_doc = None
    if args.compare and Path(args.compare).exists():
        full_doc = json.loads(Path(args.compare).read_text())

    args.out_dir.mkdir(parents=True, exist_ok=True)
    (args.out_dir / "results.json").write_text(json.dumps(doc, indent=2) + "\n")
    (REPO_ROOT / "runs" / "ablation-results.json").write_text(
        json.dumps(doc, indent=2) + "\n")
    (args.out_dir / "summary.md").write_text(
        render_ablation_summary_md(doc, args.title, full_doc))

    t = doc["totals"]
    pct = lambda v: f"{v:.0%}" if v is not None else "n/a"
    print(f"cases: {t['cases']}  findings: {t['findings']}  "
          f"tp={t['tp']} fp={t['fp']} fn={t['fn']}")
    print(f"precision={pct(t['precision'])} recall={pct(t['recall'])}  "
          f"wall: {t['wall_time_s_total']}s")
    if full_doc is not None:
        f = full_doc["totals"]
        print(f"with Prover: precision={pct(f['precision'])} recall={pct(f['recall'])} "
              f"fp={f['fp']} correct_rejections={f['correct_rejections']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
