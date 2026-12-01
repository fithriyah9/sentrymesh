#!/usr/bin/env python3
"""Day-4 end-to-end runner for SentryMesh v2.

Pipeline per target: Intake -> Stage 0 -> Analysts -> Prover ->
ledger (as Day 3), then the Day-4 stages for every *confirmed* claim:

* **Red-vs-Blue tournament** — Blue patches the claim, Red attacks
  the patched tree (original PoC + variant library), the gate
  (original PoC held + no Red break + functional probes + the repo's
  own tests or their honest absence) decides graduation, with one
  strengthened revision when the first patch breaks.
* **Outputs** — SARIF export of candidates + verdicts; a local PR
  draft (branch, body, patch file) for every graduated patch; the
  ledger-summary PR comment. Nothing is pushed anywhere.
* **DAG trace UI v1** — a static page tracing one claim from Intake
  to PR draft, rendered from this run's own records.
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
from sentrymesh.outputs.github import render_pr_comment, write_pr_draft
from sentrymesh.outputs.sarif import write_sarif
from sentrymesh.prover.prover import Prover
from sentrymesh.sandbox.manager import SandboxManager
from sentrymesh.schemas import Verdict
from sentrymesh.stage0.claims import candidates_to_claims
from sentrymesh.stage0.normalize import normalize
from sentrymesh.stage0.scanners import run_stage0
from sentrymesh.tournament.gate import Tournament
from sentrymesh.ui.trace import render_dag_html

DEFAULT_TARGETS = [REPO_ROOT / "tests" / "e2e_targets" / "target_py",
                   REPO_ROOT / "tests" / "e2e_targets" / "target_js",
                   REPO_ROOT / "tests" / "trapped_targets" / "trapped_py"]
DEFAULT_WORK_ROOT = REPO_ROOT.parent / "workspaces" / "day4"

EXPECTED_BY_LINE = {
    ("target_py", "fileserver.py", 15): Verdict.CONFIRMED,
    ("target_py", "fileserver.py", 21): Verdict.REFUTED,
    ("target_py", "blobstore.py", 11): Verdict.CONFIRMED,
    ("target_js", "static_server.js", 13): Verdict.CONFIRMED,
    ("target_js", "static_server.js", 18): Verdict.REFUTED,
}
EXPECTED_BY_CLASS = {
    ("trapped_py", "fileserver.py", "path-traversal"): Verdict.CONFIRMED,
}


def expected_for(name: str, claim) -> Verdict | None:
    return EXPECTED_BY_LINE.get((name, claim.file, claim.line)) or \
        EXPECTED_BY_CLASS.get((name, claim.file, claim.vuln_class))


def run_target(target_path: Path, work_root: Path, out_dir: Path,
               sandbox: SandboxManager, events: list) -> dict:
    name = target_path.name
    job_id = f"day4-{name}"
    intake = intake_target(str(target_path), work_root, job_id)

    stage0_dir = out_dir / name / "stage0"
    scans = run_stage0(intake.target_dir, stage0_dir)
    raw_findings = [f for scan in scans for f in scan.findings]
    candidates = normalize(raw_findings, name)
    claims, unprovable = candidates_to_claims(candidates, intake.target_dir, name)

    injection_by_file = {}
    for rel in intake.files:
        hits = scan_for_injection((intake.target_dir / rel).read_text(errors="replace"))
        if hits:
            injection_by_file[rel] = hits

    judgments, packs = run_analysts(claims, intake.target_dir)
    (out_dir / name / "analysts.json").write_text(json.dumps(
        {"packs": packs, "judgments": [j.to_dict() for j in judgments]}, indent=2) + "\n")

    def collect(kind, data):
        events.append({"target": name, "kind": kind, **data})

    prover = Prover(sandbox, work_root / job_id / "prover", max_revisions=3,
                    on_event=collect)
    entries = [prover.prove(claim, intake.target_dir) for claim in claims]
    write_ledger(entries, out_dir / name / "ledger.json")
    unprovable_dicts = [c.to_dict() for c in unprovable]
    title = f"Objection Ledger — {name}"
    (out_dir / name / "ledger.md").write_text(
        render_markdown(entries, judgments, unprovable_dicts, title) + "\n")
    (out_dir / name / "ledger.html").write_text(
        render_html(entries, judgments, unprovable_dicts, title) + "\n")

    # ---- Day 4: tournament over confirmed claims, then outputs ----
    tournament = Tournament(sandbox, work_root / job_id / "tournament", on_event=collect)
    reports = []
    entry_by_claim = {e.claim.claim_id: e for e in entries}
    for entry in entries:
        if entry.verdict is Verdict.CONFIRMED:
            reports.append(tournament.run(name, intake.target_dir, entry))
    results = [r.result for r in reports]
    tournament_rows = []
    for report in reports:
        row = report.result.to_dict()
        row["blue_problems"] = report.blue_problems
        tournament_rows.append(row)

    write_sarif(out_dir / name / "sarif.json", name, candidates, entries)
    (out_dir / name / "pr-comment.md").write_text(
        render_pr_comment(name, entries, results))
    drafts = []
    for report in reports:
        if report.result.graduated:
            draft_dir = out_dir / name / "pr-drafts" / report.result.claim_id
            draft = write_pr_draft(draft_dir, entry_by_claim[report.result.claim_id],
                                   report.result)
            drafts.append({"claim_id": report.result.claim_id, **draft})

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
        "summary": summarize(entries),
        "tournament": tournament_rows,
        "outputs": {
            "sarif": f"{name}/sarif.json",
            "pr_comment": f"{name}/pr-comment.md",
            "pr_drafts": drafts,
        },
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--targets", nargs="*", type=Path, default=DEFAULT_TARGETS)
    ap.add_argument("--work-root", type=Path, default=DEFAULT_WORK_ROOT)
    ap.add_argument("--out-dir", type=Path, default=REPO_ROOT / "runs" / "day4")
    args = ap.parse_args()

    started = time.monotonic()
    sandbox = SandboxManager(backend="auto")
    events: list[dict] = []
    results = [run_target(t, args.work_root, args.out_dir, sandbox, events)
               for t in args.targets]

    total_claims = sum(r["summary"]["claims"] for r in results)
    decided = sum(r["summary"]["confirmed"] + r["summary"]["refuted"] for r in results)
    decided_rate = round(decided / total_claims, 4) if total_claims else 0.0
    matched = [c for r in results for c in r["claims"] if c["matched_expected"] is not None]
    all_results = [row for r in results for row in r["tournament"]]
    confirmed_total = sum(r["summary"]["confirmed"] for r in results)
    red_total = sum(len(row["baseline_attempts"]) +
                    sum(len(a["red_attempts"]) for a in row["attempts"])
                    for row in all_results)
    breaks_first = {a["variant_id"] for row in all_results for a in row["attempts"]
                    if a["revision"] == 1 for a in a["red_attempts"] if a["canary_hit"]}
    doc = {
        "job_id": f"day4-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "wall_time_s": round(time.monotonic() - started, 3),
        "targets": results,
        "events": events,
        "totals": {
            "scanner_counts": {tool: sum(r["scanner_counts"].get(tool, 0) for r in results)
                               for tool in ("gitleaks", "osv-scanner", "semgrep")},
            "candidates": sum(r["candidate_counts"]["total"] for r in results),
            "claims": total_claims,
            "confirmed": confirmed_total,
            "refuted": sum(r["summary"]["refuted"] for r in results),
            "unresolved": sum(r["summary"]["unresolved"] for r in results),
            "decided_rate": decided_rate,
            "expected_matched": sum(1 for c in matched if c["matched_expected"]),
            "expected_total": len(matched),
            "analyst_judgments": sum(len(r["claims"]) * 3 for r in results),
            "claims_tournamented": len(all_results),
            "patches_graduated": sum(1 for row in all_results if row["graduated"]),
            "patches_rejected": sum(1 for row in all_results if not row["graduated"]),
            "graduated_at_revision": {
                str(rev): sum(1 for row in all_results
                              if row["graduated"] and row["graduated_revision"] == rev)
                for rev in (1, 2)},
            "red_attempts_total": red_total,
            "red_breaks_first_patch": len(breaks_first),
            "red_breaking_variants": sorted(
                {v for row in all_results for v in row["breaking_variants"]}),
            "pr_drafts_written": sum(len(r["outputs"]["pr_drafts"]) for r in results),
        },
    }
    args.out_dir.mkdir(parents=True, exist_ok=True)
    (args.out_dir / "results.json").write_text(json.dumps(doc, indent=2) + "\n")
    (REPO_ROOT / "runs" / "day4-results.json").write_text(json.dumps(doc, indent=2) + "\n")
    render_dag_html(doc, args.out_dir / "trace-ui.html")
    (args.out_dir / "buildlog-fragment.md").write_text(render_buildlog(doc) + "\n")

    t = doc["totals"]
    print(f"scanners: {t['scanner_counts']}  candidates: {t['candidates']}  claims: {t['claims']}")
    print(f"verdicts: confirmed={t['confirmed']} refuted={t['refuted']} unresolved={t['unresolved']}")
    print(f"tournament: {t['patches_graduated']}/{t['claims_tournamented']} patches graduated "
          f"(rev {t['graduated_at_revision']}), {t['red_attempts_total']} Red attempts, "
          f"breaks of first patch: {sorted(breaks_first)}")
    ok = decided_rate >= 0.5 and t["claims_tournamented"] == confirmed_total
    return 0 if ok else 1


def render_buildlog(doc: dict) -> str:
    t = doc["totals"]
    lines = [
        "",
        "---",
        "",
        "# SentryMesh v2 — BUILDLOG (Day 4)",
        "",
        f"Generated from an actual end-to-end execution of `python3 scripts/run_day4.py` "
        f"(`job_id`: `{doc['job_id']}`, timestamp: `{doc['timestamp_utc']}`).",
        "",
        "## 1. Day-4 Measured Summary",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Claims judged (pipeline) | {t['claims']} |",
        f"| `confirmed-with-evidence` | {t['confirmed']} |",
        f"| `refuted-with-evidence` | {t['refuted']} |",
        f"| `unresolved` | {t['unresolved']} |",
        f"| Decided rate | {t['decided_rate']:.2%} |",
        f"| Confirmed claims entering the tournament | {t['claims_tournamented']} |",
        f"| Patches graduated | {t['patches_graduated']} "
        f"(revision 1: {t['graduated_at_revision']['1']}, revision 2: {t['graduated_at_revision']['2']}) |",
        f"| Patches rejected (did not hold) | {t['patches_rejected']} |",
        f"| Red attempts executed (baseline + per revision) | {t['red_attempts_total']} |",
        f"| Distinct variants that broke a first patch | {t['red_breaks_first_patch']} "
        f"({', '.join(t['red_breaking_variants']) or 'none'}) |",
        f"| PR drafts written (local artifacts) | {t['pr_drafts_written']} |",
        f"| Wall-clock (full pipeline + tournament) | {doc['wall_time_s']}s |",
        "",
        "## 2. Per-Claim Tournament Detail",
        "",
        "| Target | Claim | Class | Patch outcome | Red breaks | Tests status |",
        "|---|---|---|---|---|---|",
    ]
    for r in doc["targets"]:
        for row in r["tournament"]:
            claim_row = next((c for c in r["claims"] if c["claim_id"] == row["claim_id"]), {})
            outcome = (f"graduated @ rev {row['graduated_revision']}" if row["graduated"]
                       else "rejected")
            tests = row["attempts"][-1]["tests_status"] if row["attempts"] else "—"
            lines.append(
                f"| {r['target']} | {row['claim_id']} | {claim_row.get('vuln_class', '?')} "
                f"| {outcome} | {', '.join(row['breaking_variants']) or 'none'} | {tests} |")
            for a in row["attempts"]:
                lines.append(
                    f"| | rev {a['revision']} ({a['strategy']}) | original PoC held: "
                    f"{a['original_poc_held']} | red hits: "
                    f"{sum(1 for x in a['red_attempts'] if x['canary_hit'])}"
                    f"/{len(a['red_attempts'])} | functional: {a['functional_ok']} |")
                for f in a["gate_failures"]:
                    lines.append(f"| | | gate failure | {f} | | |")
            for p in row.get("blue_problems", []):
                lines.append(f"| | | Blue could not patch | {p} | | |")
    lines += [
        "",
        "## 3. Day-4 Notes & Limits",
        "",
        "- **Blue and Red are deterministic template engines** behind the "
        "agent interfaces (per-class patch strategies; a fixed variant "
        "library) — the same honest status as the Prover's Day-1 "
        "templates and the Day-3 analysts. No LLM API is wired in this "
        "environment yet; every number above is a sandbox execution fact.",
        "- **The symlink variant is the tournament's teeth:** it plants a "
        "symlink inside the storage root pointing at the canary. "
        "Resolve-only containment (Blue revision 1 for JS) does not "
        "resolve symlinks and is expected to break there; the "
        "realpath revision exists precisely because Red measures this.",
        "- **Test gate honesty (R5):** the e2e fixtures carry no runnable "
        "test suite, so graduating patches record `no runnable test "
        "suite in target (disclosed)` — the disclosure is printed in "
        "every PR draft body. Functional probes (benign read / benign "
        "restore) still run on every patched tree.",
        "- **GitHub outputs are local artifacts:** `pr-drafts/<claim>/` "
        "holds `pr-draft.json`, `pr-body.md` and `fix.patch` per "
        "graduated patch, plus one `pr-comment.md` and one `sarif.json` "
        "per target. Nothing was pushed to a real remote.",
        "- **OpenVEX was not built** — it is first on the design's cut "
        "list (§6 R11) and Day 4 spent its budget on the tournament.",
        "- Sandbox backend on this VM remains prover-lite/bwrap (Docker "
        "cannot start containers here — see Day 1); every transcript "
        "and PoCResult is labelled with the backend that actually ran.",
    ]
    return "\n".join(lines)


if __name__ == "__main__":
    raise SystemExit(main())
