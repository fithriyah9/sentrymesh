#!/usr/bin/env python3
"""Day-2 end-to-end runner for SentryMesh v2.

For each target: Intake (snapshot into an isolated workspace *outside*
the repo — semgrep's git-aware targeting silently skips untracked files
under a git worktree) -> Stage 0 (gitleaks, osv-scanner, semgrep) ->
normalize to candidates -> promote provable candidates to Claims ->
Exploit-Prover (sandbox) -> objection ledger. Prints the per-scanner
table, writes ``runs/day2-results.json`` and a BUILDLOG fragment at
``runs/day2/buildlog-fragment.md``, and evaluates the Day-2 go/no-go
gate: decided rate (confirmed+refuted / total claims) >= 50%.

Ground truth for the two bundled e2e fixtures is keyed by
(target, file, line) — the lines of the flagged statements in
``tests/e2e_targets/``.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sentrymesh.intake.intake import intake_target
from sentrymesh.ledger.store import summarize, write_ledger
from sentrymesh.prover.prover import Prover
from sentrymesh.sandbox.manager import SandboxManager
from sentrymesh.schemas import Verdict
from sentrymesh.stage0.claims import candidates_to_claims
from sentrymesh.stage0.normalize import normalize
from sentrymesh.stage0.scanners import run_stage0

DEFAULT_TARGETS = [REPO_ROOT / "tests" / "e2e_targets" / "target_py",
                   REPO_ROOT / "tests" / "e2e_targets" / "target_js"]
DEFAULT_WORK_ROOT = REPO_ROOT.parent / "workspaces" / "day2"

# (target_name, file, line) -> expected verdict for the bundled fixtures.
EXPECTED = {
    ("target_py", "fileserver.py", 15): Verdict.CONFIRMED,   # download(): unchecked join
    ("target_py", "fileserver.py", 21): Verdict.REFUTED,     # download_safe(): realpath containment
    ("target_py", "blobstore.py", 11): Verdict.CONFIRMED,    # restore_blob(): pickle.loads
    ("target_js", "static_server.js", 13): Verdict.CONFIRMED,  # serveFile(): unchecked join
    ("target_js", "static_server.js", 18): Verdict.REFUTED,    # serveFileSafe(): resolve containment
}


def run_target(target_path: Path, work_root: Path, out_dir: Path,
               sandbox: SandboxManager) -> dict:
    name = target_path.name
    job_id = f"day2-{name}"
    intake = intake_target(str(target_path), work_root, job_id)

    stage0_dir = out_dir / name / "stage0"
    scans = run_stage0(intake.target_dir, stage0_dir)
    raw_findings = [f for scan in scans for f in scan.findings]
    candidates = normalize(raw_findings, name)
    claims, unprovable = candidates_to_claims(candidates, intake.target_dir, name)

    events: list[dict] = []
    prover = Prover(sandbox, work_root / job_id / "prover", max_revisions=3,
                    on_event=lambda kind, data: events.append({"kind": kind, **data}))
    entries = [prover.prove(claim, intake.target_dir) for claim in claims]
    write_ledger(entries, out_dir / name / "ledger.json")
    (out_dir / name / "events.json").write_text(json.dumps(events, indent=2) + "\n")

    claim_rows = []
    for claim, entry in zip(claims, entries):
        expected = EXPECTED.get((name, claim.file, claim.line))
        claim_rows.append({
            "claim_id": claim.claim_id, "vuln_class": claim.vuln_class,
            "file": claim.file, "line": claim.line,
            "verdict": entry.verdict.value,
            "expected_verdict": expected.value if expected else None,
            "matched_expected": (entry.verdict is expected) if expected else None,
            "attempts": len(entry.attempts),
            "reason": entry.reason,
        })
    return {
        "target": name,
        "source": str(target_path),
        "intake": intake.to_dict(),
        "scanners": [s.to_dict() for s in scans],
        "scanner_counts": {s.tool: len(s.findings) for s in scans},
        "scanner_errors": {s.tool: s.error for s in scans if s.error},
        "candidates": [c.to_dict() for c in candidates],
        "candidate_counts": {"total": len(candidates),
                             "provable": sum(1 for c in candidates if c.provable),
                             "unprovable": len(unprovable)},
        "unprovable_candidates": [c.to_dict() for c in unprovable],
        "claims": claim_rows,
        "summary": summarize(entries),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--targets", nargs="*", type=Path, default=DEFAULT_TARGETS)
    ap.add_argument("--work-root", type=Path, default=DEFAULT_WORK_ROOT)
    ap.add_argument("--out-dir", type=Path, default=REPO_ROOT / "runs" / "day2")
    args = ap.parse_args()

    started = time.monotonic()
    sandbox = SandboxManager(backend="auto")
    results = [run_target(t, args.work_root, args.out_dir, sandbox) for t in args.targets]

    total_claims = sum(r["summary"]["claims"] for r in results)
    decided = sum(r["summary"]["confirmed"] + r["summary"]["refuted"] for r in results)
    decided_rate = round(decided / total_claims, 4) if total_claims else 0.0
    gate_go = decided_rate >= 0.5
    matched = [c for r in results for c in r["claims"] if c["matched_expected"] is not None]
    doc = {
        "job_id": f"day2-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "wall_time_s": round(time.monotonic() - started, 3),
        "targets": results,
        "totals": {
            "scanner_counts": {tool: sum(r["scanner_counts"].get(tool, 0) for r in results)
                               for tool in ("gitleaks", "osv-scanner", "semgrep")},
            "candidates": sum(r["candidate_counts"]["total"] for r in results),
            "claims": total_claims,
            "confirmed": sum(r["summary"]["confirmed"] for r in results),
            "refuted": sum(r["summary"]["refuted"] for r in results),
            "unresolved": sum(r["summary"]["unresolved"] for r in results),
            "decided_rate": decided_rate,
            "expected_matched": sum(1 for c in matched if c["matched_expected"]),
            "expected_total": len(matched),
        },
        "gate": {"threshold": 0.5, "decided_rate": decided_rate, "go": gate_go,
                 "action": ("GO — proceed per DESIGN-V2 Day 3" if gate_go else
                            "NO-GO — narrow provable classes to the ones that decided")},
    }
    args.out_dir.mkdir(parents=True, exist_ok=True)
    (args.out_dir / "results.json").write_text(json.dumps(doc, indent=2) + "\n")
    (REPO_ROOT / "runs" / "day2-results.json").write_text(json.dumps(doc, indent=2) + "\n")
    (args.out_dir / "buildlog-fragment.md").write_text(render_buildlog(doc) + "\n")

    t = doc["totals"]
    print(f"scanners: {t['scanner_counts']}  candidates: {t['candidates']}  claims: {t['claims']}")
    print(f"verdicts: confirmed={t['confirmed']} refuted={t['refuted']} unresolved={t['unresolved']}")
    print(f"decided_rate={decided_rate:.2%}  expected {t['expected_matched']}/{t['expected_total']}  "
          f"GATE: {'GO' if gate_go else 'NO-GO'}")
    return 0 if gate_go else 1


def render_buildlog(doc: dict) -> str:
    t = doc["totals"]
    lines = [
        "",
        "---",
        "",
        "# SentryMesh v2 — BUILDLOG (Day 2)",
        "",
        f"Generated from an actual end-to-end execution of `python3 scripts/run_day2.py` "
        f"(`job_id`: `{doc['job_id']}`, timestamp: `{doc['timestamp_utc']}`).",
        "",
        "## 1. Day-2 Measured Summary",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Stage-0 findings — gitleaks | {t['scanner_counts']['gitleaks']} |",
        f"| Stage-0 findings — osv-scanner | {t['scanner_counts']['osv-scanner']} |",
        f"| Stage-0 findings — semgrep | {t['scanner_counts']['semgrep']} |",
        f"| Candidates after normalize | {t['candidates']} |",
        f"| Claims promoted to the Prover | {t['claims']} |",
        f"| `confirmed-with-evidence` | {t['confirmed']} |",
        f"| `refuted-with-evidence` | {t['refuted']} |",
        f"| `unresolved` | {t['unresolved']} |",
        f"| Decided rate (confirmed+refuted / claims) | {t['decided_rate']:.2%} |",
        f"| Ground-truth expected match | {t['expected_matched']}/{t['expected_total']} |",
        f"| **Go/No-Go gate (>= 50% decided)** | **{'GO' if doc['gate']['go'] else 'NO-GO'}** |",
        f"| Wall-clock (intake + Stage 0 + Prover) | {doc['wall_time_s']}s |",
        "",
        "## 2. Per-Target Detail",
    ]
    for r in doc["targets"]:
        lines += ["", f"### {r['target']}", "",
                  f"- Scanners: {r['scanner_counts']}"
                  + (f" — errors: {r['scanner_errors']}" if r["scanner_errors"] else ""),
                  f"- Candidates: {r['candidate_counts']['total']} "
                  f"({r['candidate_counts']['provable']} provable-class, "
                  f"{r['candidate_counts']['unprovable']} Stage-0-only labels: "
                  + ", ".join(sorted({c['label'] for c in r['unprovable_candidates']})) + ")",
                  "",
                  "| Claim | Class | File:Line | Verdict | Expected | Match |",
                  "|---|---|---|---|---|---|"]
        for c in r["claims"]:
            lines.append(f"| {c['claim_id']} | {c['vuln_class']} | {c['file']}:{c['line']} | "
                         f"{c['verdict']} | {c['expected_verdict'] or '—'} | "
                         f"{'PASS' if c['matched_expected'] else ('FAIL' if c['matched_expected'] is not None else '—')} |")
    lines += [
        "",
        "## 3. Day-2 Notes & Limits",
        "",
        "- **Intake workspaces live outside the repo on purpose:** semgrep's git-aware "
        "targeting silently scans 0 files for untracked files under a git worktree "
        "(verified Day 2: directory scan of an in-repo target = 0 files; the same tree "
        "outside any worktree scans normally). Intake therefore snapshots into a "
        "workspace outside the project repo, and the semgrep runner also passes "
        "`--no-git-ignore`.",
        "- **Stage-0-only labels stay candidates:** gitleaks secrets and osv-scanner "
        "dependency findings have no Prover class yet, so they are reported as "
        "candidates (visible, counted) and are *not* promoted to claims or verdicts.",
        "- **PoCs remain deterministic per-class templates** (as Day 1); no LLM calls "
        "were made on Day 2. The previous session's unexecuted `tests/stage0_targets/` "
        "fixtures were left untouched and unused; the Day-2 e2e fixtures are "
        "`tests/e2e_targets/` (authored Day 2).",
        "- Sandbox backend: whatever `SandboxManager(backend='auto')` selected on this "
        "VM (prover-lite/bwrap expected — Docker spin probe fails on this kernel, see Day 1).",
    ]
    return "\n".join(lines)


if __name__ == "__main__":
    raise SystemExit(main())
