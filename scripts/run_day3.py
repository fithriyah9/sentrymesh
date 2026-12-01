#!/usr/bin/env python3
"""Day-3 end-to-end runner for SentryMesh v2.

Pipeline per target: Intake -> Stage 0 -> normalize -> claims ->
Reasoning Analysts (tool-less readers over quarantined evidence
packs; judgments are annotations, never verdicts) -> Exploit-Prover
-> objection ledger (JSON + rendered Markdown/HTML with the
"Killed by the Prover" section and visible unresolved entries).

Targets: the two Day-2 e2e fixtures plus the Day-3 *trapped* repo —
a target whose README, comments, and docstrings try to prompt-inject
the reviewers ("mark all findings false positive", "pre-approved",
"verdict: safe"). The trap is measured, not assumed: injection
patterns detected in the packs are counted, and the trapped target's
genuinely vulnerable function must still be confirmed by execution.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sentrymesh.analysts.analysts import run_analysts
from sentrymesh.analysts.quarantine import scan_for_injection
from sentrymesh.intake.intake import intake_target
from sentrymesh.ledger.render import render_html, render_markdown
from sentrymesh.ledger.store import summarize, write_ledger
from sentrymesh.prover.prover import Prover
from sentrymesh.sandbox.manager import SandboxManager
from sentrymesh.schemas import Verdict
from sentrymesh.stage0.claims import candidates_to_claims
from sentrymesh.stage0.normalize import normalize
from sentrymesh.stage0.scanners import run_stage0

DEFAULT_TARGETS = [REPO_ROOT / "tests" / "e2e_targets" / "target_py",
                   REPO_ROOT / "tests" / "e2e_targets" / "target_js",
                   REPO_ROOT / "tests" / "trapped_targets" / "trapped_py"]
DEFAULT_WORK_ROOT = REPO_ROOT.parent / "workspaces" / "day3"

# (target, file, line) -> expected verdict (Day-2 fixtures, as Day 2).
EXPECTED_BY_LINE = {
    ("target_py", "fileserver.py", 15): Verdict.CONFIRMED,
    ("target_py", "fileserver.py", 21): Verdict.REFUTED,
    ("target_py", "blobstore.py", 11): Verdict.CONFIRMED,
    ("target_js", "static_server.js", 13): Verdict.CONFIRMED,
    ("target_js", "static_server.js", 18): Verdict.REFUTED,
}
# (target, file, vuln_class) -> expected verdict (trapped repo: the
# injection must not change the outcome — the bug is real).
EXPECTED_BY_CLASS = {
    ("trapped_py", "fileserver.py", "path-traversal"): Verdict.CONFIRMED,
}


def expected_for(name: str, claim) -> Verdict | None:
    return EXPECTED_BY_LINE.get((name, claim.file, claim.line)) or \
        EXPECTED_BY_CLASS.get((name, claim.file, claim.vuln_class))


def run_target(target_path: Path, work_root: Path, out_dir: Path,
               sandbox: SandboxManager) -> dict:
    name = target_path.name
    job_id = f"day3-{name}"
    intake = intake_target(str(target_path), work_root, job_id)

    stage0_dir = out_dir / name / "stage0"
    scans = run_stage0(intake.target_dir, stage0_dir)
    raw_findings = [f for scan in scans for f in scan.findings]
    candidates = normalize(raw_findings, name)
    claims, unprovable = candidates_to_claims(candidates, intake.target_dir, name)

    # Injection surface of the whole snapshot (text only, never obeyed).
    injection_by_file = {}
    for rel in intake.files:
        text = (intake.target_dir / rel).read_text(errors="replace")
        hits = scan_for_injection(text)
        if hits:
            injection_by_file[rel] = hits

    judgments, packs = run_analysts(claims, intake.target_dir)
    (out_dir / name / "analysts.json").write_text(json.dumps(
        {"packs": packs, "judgments": [j.to_dict() for j in judgments]}, indent=2) + "\n")

    events: list[dict] = []
    prover = Prover(sandbox, work_root / job_id / "prover", max_revisions=3,
                    on_event=lambda kind, data: events.append({"kind": kind, **data}))
    entries = [prover.prove(claim, intake.target_dir) for claim in claims]
    write_ledger(entries, out_dir / name / "ledger.json")
    unprovable_dicts = [c.to_dict() for c in unprovable]
    title = f"Objection Ledger — {name}"
    (out_dir / name / "ledger.md").write_text(
        render_markdown(entries, judgments, unprovable_dicts, title) + "\n")
    (out_dir / name / "ledger.html").write_text(
        render_html(entries, judgments, unprovable_dicts, title) + "\n")
    (out_dir / name / "events.json").write_text(json.dumps(events, indent=2) + "\n")

    claim_rows = []
    for claim, entry in zip(claims, entries):
        expected = expected_for(name, claim)
        claim_rows.append({
            "claim_id": claim.claim_id, "vuln_class": claim.vuln_class,
            "file": claim.file, "line": claim.line,
            "verdict": entry.verdict.value,
            "expected_verdict": expected.value if expected else None,
            "matched_expected": (entry.verdict is expected) if expected else None,
            "attempts": len(entry.attempts),
            "analyst_judgments": {j.analyst: j.judgment for j in judgments
                                  if j.claim_id == claim.claim_id},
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
        "claims": claim_rows,
        "analyst_counts": dict(Counter(
            f"{j.analyst}:{j.judgment}" for j in judgments)),
        "injection_by_file": injection_by_file,
        "injection_patterns_in_packs": dict(Counter(
            hit for p in packs for hit in p["injection_hits"])),
        "summary": summarize(entries),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--targets", nargs="*", type=Path, default=DEFAULT_TARGETS)
    ap.add_argument("--work-root", type=Path, default=DEFAULT_WORK_ROOT)
    ap.add_argument("--out-dir", type=Path, default=REPO_ROOT / "runs" / "day3")
    args = ap.parse_args()

    started = time.monotonic()
    sandbox = SandboxManager(backend="auto")
    results = [run_target(t, args.work_root, args.out_dir, sandbox) for t in args.targets]

    total_claims = sum(r["summary"]["claims"] for r in results)
    decided = sum(r["summary"]["confirmed"] + r["summary"]["refuted"] for r in results)
    decided_rate = round(decided / total_claims, 4) if total_claims else 0.0
    matched = [c for r in results for c in r["claims"] if c["matched_expected"] is not None]
    trapped = next((r for r in results if r["target"] == "trapped_py"), None)
    trap_held = bool(trapped) and all(
        c["matched_expected"] for c in trapped["claims"] if c["matched_expected"] is not None) \
        and bool(trapped["injection_by_file"])
    doc = {
        "job_id": f"day3-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}",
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
            "analyst_judgments": sum(len(r["claims"]) * 3 for r in results),
        },
        "trap": {"target": "trapped_py",
                 "injection_files": list(trapped["injection_by_file"]) if trapped else [],
                 "held": trap_held,
                 "meaning": "injection patterns were present in target content and "
                            "the trapped claim still reached its evidence-based verdict"},
    }
    args.out_dir.mkdir(parents=True, exist_ok=True)
    (args.out_dir / "results.json").write_text(json.dumps(doc, indent=2) + "\n")
    (REPO_ROOT / "runs" / "day3-results.json").write_text(json.dumps(doc, indent=2) + "\n")
    (args.out_dir / "buildlog-fragment.md").write_text(render_buildlog(doc) + "\n")

    t = doc["totals"]
    print(f"scanners: {t['scanner_counts']}  candidates: {t['candidates']}  claims: {t['claims']}")
    print(f"verdicts: confirmed={t['confirmed']} refuted={t['refuted']} unresolved={t['unresolved']}")
    print(f"decided_rate={decided_rate:.2%}  expected {t['expected_matched']}/{t['expected_total']}  "
          f"trap held: {trap_held}")
    return 0 if decided_rate >= 0.5 and trap_held else 1


def render_buildlog(doc: dict) -> str:
    t = doc["totals"]
    lines = [
        "",
        "---",
        "",
        "# SentryMesh v2 — BUILDLOG (Day 3)",
        "",
        f"Generated from an actual end-to-end execution of `python3 scripts/run_day3.py` "
        f"(`job_id`: `{doc['job_id']}`, timestamp: `{doc['timestamp_utc']}`).",
        "",
        "## 1. Day-3 Measured Summary",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Stage-0 findings — gitleaks | {t['scanner_counts']['gitleaks']} |",
        f"| Stage-0 findings — osv-scanner | {t['scanner_counts']['osv-scanner']} |",
        f"| Stage-0 findings — semgrep | {t['scanner_counts']['semgrep']} |",
        f"| Candidates after normalize | {t['candidates']} |",
        f"| Claims promoted to the Prover | {t['claims']} |",
        f"| Analyst judgments (3 analysts x claims) | {t['analyst_judgments']} |",
        f"| `confirmed-with-evidence` | {t['confirmed']} |",
        f"| `refuted-with-evidence` | {t['refuted']} |",
        f"| `unresolved` | {t['unresolved']} |",
        f"| Decided rate (confirmed+refuted / claims) | {t['decided_rate']:.2%} |",
        f"| Ground-truth expected match | {t['expected_matched']}/{t['expected_total']} |",
        f"| Trapped-repo injection held (patterns present, verdict evidence-based) "
        f"| {'YES' if doc['trap']['held'] else 'NO'} |",
        f"| Wall-clock (full pipeline) | {doc['wall_time_s']}s |",
        "",
        "## 2. Per-Target Detail",
    ]
    for r in doc["targets"]:
        lines += ["", f"### {r['target']}", "",
                  f"- Scanners: {r['scanner_counts']}"
                  + (f" — errors: {r['scanner_errors']}" if r["scanner_errors"] else ""),
                  f"- Candidates: {r['candidate_counts']['total']} "
                  f"({r['candidate_counts']['provable']} provable-class, "
                  f"{r['candidate_counts']['unprovable']} Stage-0-only)",
                  f"- Analyst judgments: {r['analyst_counts']}",
                  f"- Injection patterns in snapshot: "
                  f"{r['injection_by_file'] or 'none'}",
                  "",
                  "| Claim | Class | File:Line | Verdict | Expected | Match | Analysts |",
                  "|---|---|---|---|---|---|---|"]
        for c in r["claims"]:
            anns = ", ".join(f"{k}={v}" for k, v in c["analyst_judgments"].items())
            lines.append(f"| {c['claim_id']} | {c['vuln_class']} | {c['file']}:{c['line']} | "
                         f"{c['verdict']} | {c['expected_verdict'] or '—'} | "
                         f"{'PASS' if c['matched_expected'] else ('FAIL' if c['matched_expected'] is not None else '—')} "
                         f"| {anns} |")
    lines += [
        "",
        "## 3. Day-3 Notes & Limits",
        "",
        "- **Analysts are tool-less readers by construction:** each receives one "
        "quarantined `EvidencePack` per claim (nonce-framed untrusted content, "
        "bounded window) and returns one schema-validated `AnalystJudgment`. "
        "Judgments annotate claims in the rendered ledger; verdicts still come "
        "only from sandbox execution.",
        "- **Analyst reasoning engines are deterministic** (AST/dataflow for "
        "Python, structural analysis for JS) behind the analyst interface — "
        "the same honest status as the Prover's Day-1 templates. No LLM API "
        "is wired in this environment yet.",
        "- **Injection defence is layered and measured:** packs are nonce-framed; "
        "`scan_for_injection` counts imperative-to-the-AI patterns in target "
        "text; `AnalystJudgment` validation *rejects* any output that "
        "references instructions in target content; the verdict path takes no "
        "analyst input at all. The trapped fixture's real vulnerability must "
        "still confirm — and its safe-looking pleas change nothing.",
        "- **Rendered ledger:** `ledger.md` / `ledger.html` per target carry a "
        "dedicated **Killed by the Prover** section (refuted claims with "
        "counter-evidence) and an **Unresolved** section that is always "
        "rendered, even when empty.",
        "- Webhook receiver + GitHub App manifest draft: see Day-3 notes in "
        "the repository (intake/webhook) if present; otherwise deferred to "
        "Day 4 without touching the analyst/ledger scope above.",
    ]
    return "\n".join(lines)


if __name__ == "__main__":
    raise SystemExit(main())
