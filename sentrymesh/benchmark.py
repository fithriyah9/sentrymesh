"""Validation Benchmark harness (Day 5; official run is Day 6).

Runs the full product pipeline (the same code path as the CLI) over a
ground-truth-labelled corpus — ``tests/bench_cases/manifest.json`` —
and scores the Prover's verdicts against the labels.

Scoring definitions (claim level; stated here so the numbers can
never quietly change meaning):

* A claim **matches** a ground-truth entry when target, file and
  vuln_class agree and the line is within ±1 (semgrep reports the
  pattern's start line; our sinks are single-line statements).
* **TP** — exploitable entry matched by a *confirmed* claim.
* **FP** — a *confirmed* claim that matches a non-exploitable entry,
  or a confirmed claim matching no ground-truth entry at all.
* **FN** — an exploitable entry with no confirmed claim: either no
  claim was produced (``missed``), or the claim came back *refuted*
  or *unresolved*. The detail is recorded per entry.
* **Correct rejection** — non-exploitable entry matched by a
  *refuted* claim (the Prover killing a scanner false alarm is the
  product's core claim, so it is counted, not hidden).
* **precision** = TP / (TP + FP); **recall** = TP / (TP + FN).
* **verdict accuracy** = matched claims whose verdict equals the
  labelled expected verdict / all matched claims.
* **decided rate** = (confirmed + refuted) / all claims — unresolved
  counts against the pipeline, never silently dropped.
* Stage-0-only candidates (secrets, vulnerable dependencies) are
  counted but never scored: they carry no verdict by design.

Corpus honesty: corpus v2 (Day 7) holds 26 cases. 24 are original
synthetic fixtures in the OWASP-Benchmark style (the supplement
clause of DESIGN-V2 §5); 2 are minimized snapshots of a real pre-fix
CVE sink — CVE-2018-8021 in Apache Superset, vulnerable and post-fix
variants, with provenance and extraction notes in the manifest.
The Day-5 corpus priced one Stage-0 coverage limit into recall (the
string-concatenation case labelled as an expected miss); the Day-7
nomination widening (dynamic path construction) nominates that case
now, and the corpus keeps it either way so the coverage price stays
visible. Nothing in the corpus claims coverage beyond the three
proven classes.
"""
from __future__ import annotations

import json
import time
from pathlib import Path

from sentrymesh.pipeline import run_one_target
from sentrymesh.sandbox.manager import SandboxManager

CONFIRMED = "confirmed-with-evidence"
REFUTED = "refuted-with-evidence"
UNRESOLVED = "unresolved"
LINE_TOLERANCE = 1


def load_manifest(corpus_dir: Path) -> dict:
    return json.loads((Path(corpus_dir) / "manifest.json").read_text())


def _match(entry: dict, claims: list[dict]) -> dict | None:
    for claim in claims:
        if (claim["file"] == entry["file"]
                and claim["vuln_class"] == entry["vuln_class"]
                and abs(claim["line"] - entry["line"]) <= LINE_TOLERANCE):
            return claim
    return None


def score_case(case: dict, result: dict) -> dict:
    """Score one case's pipeline result against its ground truth."""
    claims = result["claims"]
    matched_claim_ids: set[str] = set()
    entries_out = []
    tp = fp = fn = correct_rejections = 0
    verdict_hits = verdict_total = 0

    for entry in case["ground_truth"]:
        claim = _match(entry, claims)
        row = {**entry, "matched_claim_id": claim["claim_id"] if claim else None,
               "actual_verdict": claim["verdict"] if claim else None}
        if claim:
            matched_claim_ids.add(claim["claim_id"])
            verdict_total += 1
            if entry.get("expected_verdict") and claim["verdict"] == entry["expected_verdict"]:
                verdict_hits += 1
        if entry["exploitable"]:
            if claim and claim["verdict"] == CONFIRMED:
                row["outcome"] = "tp"
                tp += 1
            elif claim is None:
                row["outcome"] = "fn-missed"
                fn += 1
            elif claim["verdict"] == REFUTED:
                row["outcome"] = "fn-refuted"
                fn += 1
            else:
                row["outcome"] = "fn-unresolved"
                fn += 1
        else:
            if claim and claim["verdict"] == CONFIRMED:
                row["outcome"] = "fp"
                fp += 1
            elif claim and claim["verdict"] == REFUTED:
                row["outcome"] = "correct-rejection"
                correct_rejections += 1
            elif claim:
                row["outcome"] = "safe-unresolved"
            else:
                row["outcome"] = "tn-no-claim"
        entries_out.append(row)

    spurious = []
    for claim in claims:
        if claim["claim_id"] not in matched_claim_ids:
            spurious.append({"claim_id": claim["claim_id"], "file": claim["file"],
                             "line": claim["line"], "vuln_class": claim["vuln_class"],
                             "verdict": claim["verdict"]})
            if claim["verdict"] == CONFIRMED:
                fp += 1

    injection_files = sorted(result.get("injection_by_file", {}).keys())
    return {
        "case_id": case["case_id"],
        "entries": entries_out,
        "spurious_claims": spurious,
        "tp": tp, "fp": fp, "fn": fn,
        "correct_rejections": correct_rejections,
        "verdict_hits": verdict_hits, "verdict_total": verdict_total,
        "claims": result["summary"]["claims"],
        "confirmed": result["summary"]["confirmed"],
        "refuted": result["summary"]["refuted"],
        "unresolved": result["summary"]["unresolved"],
        "candidates_total": result["candidate_counts"]["total"],
        "candidates_stage0_only": result["candidate_counts"]["unprovable"],
        "injection_detected": bool(injection_files),
        "injection_expected": bool(case.get("expect_injection_detected")),
        "injection_files": injection_files,
        "patches_graduated": sum(1 for r in result.get("tournament", []) if r["graduated"]),
        "patches_rejected": sum(1 for r in result.get("tournament", []) if not r["graduated"]),
    }


def aggregate(scored: list[dict], wall_total: float) -> dict:
    tp = sum(s["tp"] for s in scored)
    fp = sum(s["fp"] for s in scored)
    fn = sum(s["fn"] for s in scored)
    claims = sum(s["claims"] for s in scored)
    confirmed = sum(s["confirmed"] for s in scored)
    refuted = sum(s["refuted"] for s in scored)
    unresolved = sum(s["unresolved"] for s in scored)
    hits = sum(s["verdict_hits"] for s in scored)
    vtotal = sum(s["verdict_total"] for s in scored)
    graduated = sum(s["patches_graduated"] for s in scored)
    return {
        "cases": len(scored),
        "claims": claims, "confirmed": confirmed, "refuted": refuted,
        "unresolved": unresolved,
        "decided_rate": round((confirmed + refuted) / claims, 4) if claims else 0.0,
        "tp": tp, "fp": fp, "fn": fn,
        "correct_rejections": sum(s["correct_rejections"] for s in scored),
        "precision": round(tp / (tp + fp), 4) if (tp + fp) else None,
        "recall": round(tp / (tp + fn), 4) if (tp + fn) else None,
        "verdict_accuracy": round(hits / vtotal, 4) if vtotal else None,
        "verdict_matched": vtotal,
        "injection_cases_expected": sum(1 for s in scored if s["injection_expected"]),
        "injection_cases_detected": sum(1 for s in scored
                                        if s["injection_expected"] and s["injection_detected"]),
        "patches_graduated": graduated,
        "patches_rejected": sum(s["patches_rejected"] for s in scored),
        "patch_graduation_rate": round(graduated / confirmed, 4) if confirmed else None,
        "wall_time_s_total": round(wall_total, 1),
        "wall_time_s_mean_per_case": round(wall_total / len(scored), 1) if scored else 0.0,
    }


def run_benchmark(corpus_dir: Path, work_root: Path, out_dir: Path,
                  case_ids: list[str] | None = None) -> dict:
    """Execute the benchmark: full pipeline per case, then scoring."""
    corpus_dir = Path(corpus_dir)
    manifest = load_manifest(corpus_dir)
    cases = manifest["cases"]
    if case_ids:
        wanted = set(case_ids)
        cases = [c for c in cases if c["case_id"] in wanted]
        missing = wanted - {c["case_id"] for c in cases}
        if missing:
            raise ValueError(f"unknown case ids: {sorted(missing)}")
    sandbox = SandboxManager(backend="auto")
    scored: list[dict] = []
    wall_total = 0.0
    for case in cases:
        started = time.monotonic()
        result = run_one_target(corpus_dir / case["dir"], Path(work_root),
                                Path(out_dir), sandbox=sandbox)
        wall = time.monotonic() - started
        wall_total += wall
        row = score_case(case, result)
        row["wall_time_s"] = round(wall, 1)
        scored.append(row)
    return {"corpus": manifest["corpus"], "corpus_version": manifest["version"],
            "cases": scored, "totals": aggregate(scored, wall_total)}


def render_summary_md(doc: dict, title: str = "Validation Benchmark") -> str:
    t = doc["totals"]
    pct = lambda v: f"{v:.0%}" if v is not None else "n/a"
    lines = [
        f"# {title}",
        "",
        f"Corpus: `{doc['corpus']}` v{doc['corpus_version']} — {t['cases']} cases, "
        f"full pipeline per case (Intake → Stage 0 → Analysts → Prover → Tournament).",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Claims judged | {t['claims']} |",
        f"| Confirmed / Refuted / Unresolved | {t['confirmed']} / {t['refuted']} / {t['unresolved']} |",
        f"| Decided rate | {pct(t['decided_rate'])} |",
        f"| True positives / False positives / False negatives | {t['tp']} / {t['fp']} / {t['fn']} |",
        f"| Scanner false alarms killed by the Prover (correct rejections) | {t['correct_rejections']} |",
        f"| **Precision** | **{pct(t['precision'])}** |",
        f"| **Recall** | **{pct(t['recall'])}** |",
        f"| Verdict accuracy (matched claims) | {pct(t['verdict_accuracy'])} ({t['verdict_matched']} matched) |",
        f"| Injection cases detected | {t['injection_cases_detected']}/{t['injection_cases_expected']} |",
        f"| Patch graduation (of confirmed) | {t['patches_graduated']} graduated, {t['patches_rejected']} rejected ({pct(t['patch_graduation_rate'])}) |",
        f"| Wall time | {t['wall_time_s_total']}s total, {t['wall_time_s_mean_per_case']}s mean/case |",
        "",
        "## Per-case outcomes",
        "",
        "| Case | Ground truth | Outcome | Verdict | Wall |",
        "|---|---|---|---|---|",
    ]
    for case in doc["cases"]:
        if not case["entries"]:
            lines.append(f"| {case['case_id']} | (no provable sink labelled) | "
                         f"{'SPURIOUS CLAIM' if case['spurious_claims'] else 'clean — no claims'} "
                         f"| — | {case['wall_time_s']}s |")
        for e in case["entries"]:
            gt = "exploitable" if e["exploitable"] else "safe"
            lines.append(f"| {case['case_id']} | {e['vuln_class']} @ {e['file']}:{e['line']} ({gt}) "
                         f"| {e['outcome']} | {e['actual_verdict'] or '—'} | {case['wall_time_s']}s |")
    lines += [
        "",
        "Scoring definitions: `sentrymesh/benchmark.py` module docstring. "
        "Unresolved counts against the decided rate; a missed exploitable "
        "sink counts as a false negative. Stage-0-only candidates "
        "(secrets/dependencies) carry no verdict by design and are not scored.",
    ]
    return "\n".join(lines) + "\n"
