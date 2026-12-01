"""Ablation harness (Day 6): the same pipeline WITHOUT the Prover.

DESIGN-V2 §5 names this comparison the benchmark's centerpiece: run
the identical corpus through Stage 0 + analysts only — no Exploit-
Prover, no sandbox execution, no verdicts — and treat every promoted
claim as a *reported finding*, exactly the way a scanner-plus-triage
product ships its results. The delta against the full pipeline's
numbers is the Prover's measured effect, not a marketing claim.

Implementation honesty: the stages that run here are the same
functions the full pipeline runs, in the same order (Intake →
Stage 0 → normalize → claim promotion → analysts). Analyst judgments
are computed and recorded, but — exactly as in the full pipeline,
where judgments never change verdicts — they do not filter findings
here either. The only thing removed is the Prover stage (and with it
the tournament, which has no confirmed claims to work on).

Scoring definitions (finding level; stated here so the numbers can
never quietly change meaning — deliberately parallel to
``sentrymesh/benchmark.py``):

* A **finding** is any provable-class claim promoted by Stage 0.
  Without the Prover there is no verdict, so every finding is
  reported as-is.
* A finding **matches** a ground-truth entry under the benchmark's
  rule (same target, file and vuln_class, line within ±1).
* **TP** — finding matching an exploitable entry.
* **FP** — finding matching a non-exploitable entry, or a finding
  matching no ground-truth entry at all. Every FP here is a false
  alarm a user of the no-Prover product would have to triage.
* **FN** — an exploitable entry with no matching finding. (The only
  FN kind possible in this mode is ``missed``: with no verdicts,
  nothing can be wrongly refuted or left unresolved.)
* **Correct rejections** are impossible by construction — nothing in
  this mode can kill a false alarm — and are reported as 0, never
  omitted.
* **precision** = TP / (TP + FP); **recall** = TP / (TP + FN) —
  the same formulas as the full benchmark.
* Stage-0-only candidates (secrets, vulnerable dependencies) are
  counted but never scored, same as the full benchmark.
"""
from __future__ import annotations

import json
import time
from collections import Counter
from pathlib import Path

from sentrymesh.analysts.analysts import run_analysts
from sentrymesh.benchmark import _match, load_manifest
from sentrymesh.intake.intake import intake_target
from sentrymesh.stage0.claims import candidates_to_claims
from sentrymesh.stage0.normalize import normalize
from sentrymesh.stage0.scanners import run_stage0

REPORTED = "reported-unproven (no Prover in ablation mode)"


def run_ablation_target(target_path: Path, work_root: Path, out_dir: Path) -> dict:
    """Intake → Stage 0 → analysts over one target. No Prover.

    Returns a result dict shaped for scoring: ``findings`` are the
    promoted claims (file/line/vuln_class/claim_id + analyst
    annotations), plus the same candidate accounting the full
    benchmark reports.
    """
    target_path = Path(target_path)
    name = target_path.name
    job_id = f"ablation-{name}"
    intake = intake_target(str(target_path), work_root, job_id)

    stage0_dir = Path(out_dir) / name / "stage0"
    scans = run_stage0(intake.target_dir, stage0_dir)
    raw_findings = [f for scan in scans for f in scan.findings]
    candidates = normalize(raw_findings, name)
    claims, unprovable = candidates_to_claims(candidates, intake.target_dir, name)

    judgments, packs = run_analysts(claims, intake.target_dir)
    target_out = Path(out_dir) / name
    target_out.mkdir(parents=True, exist_ok=True)
    (target_out / "analysts.json").write_text(json.dumps(
        {"packs": packs, "judgments": [j.to_dict() for j in judgments]},
        indent=2) + "\n")

    finding_rows = [{
        "claim_id": claim.claim_id, "vuln_class": claim.vuln_class,
        "file": claim.file, "line": claim.line, "verdict": REPORTED,
        "analyst_judgments": {j.analyst: j.judgment for j in judgments
                              if j.claim_id == claim.claim_id},
    } for claim in claims]
    (target_out / "findings.json").write_text(
        json.dumps(finding_rows, indent=2) + "\n")
    return {
        "target": name,
        "scanner_counts": {s.tool: len(s.findings) for s in scans},
        "scanner_errors": {s.tool: s.error for s in scans if s.error},
        "candidate_counts": {"total": len(candidates),
                             "provable": sum(1 for c in candidates if c.provable),
                             "unprovable": len(unprovable)},
        "analyst_counts": dict(Counter(
            f"{j.analyst}:{j.judgment}" for j in judgments)),
        "findings": finding_rows,
    }


def score_ablation_case(case: dict, result: dict) -> dict:
    """Score one case's no-Prover findings against its ground truth."""
    findings = result["findings"]
    matched_ids: set[str] = set()
    entries_out = []
    tp = fp = fn = 0

    for entry in case["ground_truth"]:
        finding = _match(entry, findings)
        row = {**entry,
               "matched_claim_id": finding["claim_id"] if finding else None}
        if finding:
            matched_ids.add(finding["claim_id"])
        if entry["exploitable"]:
            if finding:
                row["outcome"] = "tp"
                tp += 1
            else:
                row["outcome"] = "fn-missed"
                fn += 1
        else:
            if finding:
                row["outcome"] = "fp"
                fp += 1
            else:
                row["outcome"] = "tn-no-finding"
        entries_out.append(row)

    spurious = []
    for finding in findings:
        if finding["claim_id"] not in matched_ids:
            spurious.append({"claim_id": finding["claim_id"],
                             "file": finding["file"], "line": finding["line"],
                             "vuln_class": finding["vuln_class"]})
            fp += 1

    return {
        "case_id": case["case_id"],
        "entries": entries_out,
        "spurious_findings": spurious,
        "tp": tp, "fp": fp, "fn": fn,
        "correct_rejections": 0,  # impossible by construction — see docstring
        "findings": len(findings),
        "candidates_total": result["candidate_counts"]["total"],
        "candidates_stage0_only": result["candidate_counts"]["unprovable"],
    }


def aggregate_ablation(scored: list[dict], wall_total: float) -> dict:
    tp = sum(s["tp"] for s in scored)
    fp = sum(s["fp"] for s in scored)
    fn = sum(s["fn"] for s in scored)
    return {
        "cases": len(scored),
        "findings": sum(s["findings"] for s in scored),
        "tp": tp, "fp": fp, "fn": fn,
        "correct_rejections": 0,
        "precision": round(tp / (tp + fp), 4) if (tp + fp) else None,
        "recall": round(tp / (tp + fn), 4) if (tp + fn) else None,
        "wall_time_s_total": round(wall_total, 1),
        "wall_time_s_mean_per_case": round(wall_total / len(scored), 1) if scored else 0.0,
    }


def run_ablation(corpus_dir: Path, work_root: Path, out_dir: Path,
                 case_ids: list[str] | None = None) -> dict:
    """Execute the ablation: no-Prover pipeline per case, then scoring."""
    corpus_dir = Path(corpus_dir)
    manifest = load_manifest(corpus_dir)
    cases = manifest["cases"]
    if case_ids:
        wanted = set(case_ids)
        cases = [c for c in cases if c["case_id"] in wanted]
        missing = wanted - {c["case_id"] for c in cases}
        if missing:
            raise ValueError(f"unknown case ids: {sorted(missing)}")
    scored: list[dict] = []
    wall_total = 0.0
    for case in cases:
        started = time.monotonic()
        result = run_ablation_target(corpus_dir / case["dir"], Path(work_root),
                                      Path(out_dir))
        wall = time.monotonic() - started
        wall_total += wall
        row = score_ablation_case(case, result)
        row["wall_time_s"] = round(wall, 1)
        scored.append(row)
    return {"corpus": manifest["corpus"], "corpus_version": manifest["version"],
            "mode": "ablation-no-prover",
            "cases": scored, "totals": aggregate_ablation(scored, wall_total)}


def render_ablation_summary_md(doc: dict, title: str = "Ablation — no Prover",
                               full_doc: dict | None = None) -> str:
    t = doc["totals"]
    pct = lambda v: f"{v:.0%}" if v is not None else "n/a"
    lines = [
        f"# {title}",
        "",
        f"Corpus: `{doc['corpus']}` v{doc['corpus_version']} — {t['cases']} cases, "
        "no-Prover pipeline per case (Intake → Stage 0 → Analysts; every "
        "promoted claim reported as a finding, no verdicts).",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Findings reported | {t['findings']} |",
        f"| True positives / False positives / False negatives | {t['tp']} / {t['fp']} / {t['fn']} |",
        f"| Scanner false alarms killed (correct rejections) | {t['correct_rejections']} — impossible in this mode by construction |",
        f"| **Precision** | **{pct(t['precision'])}** |",
        f"| **Recall** | **{pct(t['recall'])}** |",
        f"| Wall time | {t['wall_time_s_total']}s total, {t['wall_time_s_mean_per_case']}s mean/case |",
        "",
        "## Per-case outcomes",
        "",
        "| Case | Ground truth | Outcome | Wall |",
        "|---|---|---|---|",
    ]
    for case in doc["cases"]:
        if not case["entries"]:
            lines.append(f"| {case['case_id']} | (no provable sink labelled) | "
                         f"{'SPURIOUS FINDING' if case['spurious_findings'] else 'clean — no findings'} "
                         f"| {case['wall_time_s']}s |")
        for e in case["entries"]:
            gt = "exploitable" if e["exploitable"] else "safe"
            lines.append(f"| {case['case_id']} | {e['vuln_class']} @ {e['file']}:{e['line']} "
                         f"({gt}) | {e['outcome']} | {case['wall_time_s']}s |")
    if full_doc is not None:
        f = full_doc["totals"]
        alarms = t["fp"]
        killed = f["correct_rejections"]
        removed = (f"{killed / alarms:.0%} of the false alarms this mode reports"
                   if alarms else "n/a (this mode reported no false alarms)")
        lines += [
            "",
            "## The Prover's measured effect (same corpus, same run day)",
            "",
            "| Metric | Without Prover (ablation) | With Prover (full pipeline) |",
            "|---|---|---|",
            f"| Precision | {pct(t['precision'])} | {pct(f['precision'])} |",
            f"| Recall | {pct(t['recall'])} | {pct(f['recall'])} |",
            f"| False positives shipped to the user | {t['fp']} | {f['fp']} |",
            f"| Scanner false alarms killed by execution | 0 (impossible here) | {killed} |",
            f"| Decided rate | n/a — no verdicts exist | {pct(f['decided_rate'])} |",
            f"| Wall time per case | {t['wall_time_s_mean_per_case']}s | {f['wall_time_s_mean_per_case']}s |",
            "",
            f"On this corpus the Prover stage removed **{removed}** "
            f"({killed} of {alarms}), at a measured recall cost of "
            f"{pct(t['recall'])} → {pct(f['recall'])} and "
            f"{f['wall_time_s_mean_per_case'] - t['wall_time_s_mean_per_case']:+.1f}s "
            "wall time per case. Both directions are reported: execution "
            "proving costs time, and any claim it refutes wrongly or leaves "
            "unresolved would show up here as lost recall.",
        ]
    lines += [
        "",
        "Scoring definitions: `sentrymesh/ablation.py` module docstring. "
        "Stage-0-only candidates (secrets/dependencies) carry no claim by "
        "design and are not scored in either mode.",
    ]
    return "\n".join(lines) + "\n"
