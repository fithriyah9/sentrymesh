"""SentryMesh command-line surface (Day 5).

One command runs the whole pipeline over any repo — a local path or a
public git URL:

    sentrymesh <path-or-git-url> [--out-dir DIR] [--work-root DIR]
                                 [--results-json FILE]

It prints a short human summary (what the scanners found, what the
Prover decided, whether patches graduated, where the artifacts are)
and writes the full artifact set per target: objection ledger
(JSON/Markdown/HTML), analyst judgments, SARIF, PR comment, and PR
drafts for patches that survived the Red-vs-Blue tournament.

Exit code: 0 when the run completed and the decided rate
(confirmed + refuted / claims) is at least 50% — the same go/no-go
bar the daily runners used — or when there were no provable claims
to decide; 1 below that bar; 2 on usage/intake errors.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from sentrymesh.pipeline import format_summary_block, run_one_target

_REPO_ROOT = Path(__file__).resolve().parent.parent


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="sentrymesh",
        description="Run the full SentryMesh pipeline (Intake -> Stage 0 -> "
                    "Analysts -> Prover -> Ledger -> Red-vs-Blue tournament "
                    "-> artifacts) over a local repo path or a git URL.")
    ap.add_argument("target", help="local directory path or git URL "
                                   "(https://…, git@…, *.git)")
    ap.add_argument("--out-dir", type=Path, default=None,
                    help="artifact root (default: runs/cli/<target>-<timestamp>)")
    ap.add_argument("--work-root", type=Path,
                    default=_REPO_ROOT.parent / "workspaces" / "cli",
                    help="scratch root for intake snapshots and sandbox staging")
    ap.add_argument("--results-json", type=Path, default=None,
                    help="also write the full machine-readable result here")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    target_name = str(args.target).rstrip("/").rsplit("/", 1)[-1].removesuffix(".git")
    out_dir = args.out_dir or (_REPO_ROOT / "runs" / "cli" / f"{target_name}-{stamp}")

    print(f"SentryMesh — full pipeline over: {args.target}")
    print(f"artifacts -> {out_dir}")
    started = time.monotonic()
    try:
        result = run_one_target(args.target, args.work_root, out_dir)
    except (FileNotFoundError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    wall = round(time.monotonic() - started, 1)

    print(format_summary_block(result["human_summary"], out_dir))
    print(f"  wall time: {wall}s")

    doc = {"tool": "sentrymesh-cli", "timestamp_utc":
           datetime.now(timezone.utc).isoformat(), "wall_time_s": wall,
           "target_arg": str(args.target), "result": result}
    results_path = args.results_json or (out_dir / "cli-results.json")
    results_path.parent.mkdir(parents=True, exist_ok=True)
    results_path.write_text(json.dumps(doc, indent=2, default=str) + "\n")
    print(f"  full result: {results_path}")

    s = result["summary"]
    if s["claims"] == 0:
        return 0
    return 0 if s["decided_rate"] >= 0.5 else 1


if __name__ == "__main__":
    raise SystemExit(main())
