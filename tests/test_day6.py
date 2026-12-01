"""Day-6 tests: ablation (no-Prover) scoring math + a two-case run.

Two tiers, same split as Days 3–5:

* Pure-logic tests — the ablation scoring definitions from
  ``sentrymesh/ablation.py`` exercised on synthetic findings, plus
  the comparison renderer. These run anywhere.
* ``AblationRunTest`` — executes Intake → Stage 0 → analysts (no
  sandbox execution of target code; the Prover never runs in this
  mode) over two corpus cases and checks the accounting end to end.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
CORPUS_DIR = REPO_ROOT / "tests" / "bench_cases"

from sentrymesh.ablation import (aggregate_ablation, render_ablation_summary_md,
                                 run_ablation, score_ablation_case)


def _finding(cid, file, line, vuln_class):
    return {"claim_id": cid, "file": file, "line": line,
            "vuln_class": vuln_class, "verdict": "reported-unproven"}


def _fake_result(findings):
    return {"findings": findings,
            "candidate_counts": {"total": len(findings),
                                 "provable": len(findings), "unprovable": 0}}


class AblationScoringTest(unittest.TestCase):
    def test_tp_fp_fn_and_spurious_accounting(self):
        case = {"case_id": "fake", "ground_truth": [
            {"file": "a.py", "line": 10, "vuln_class": "path-traversal",
             "exploitable": True},
            {"file": "a.py", "line": 20, "vuln_class": "path-traversal",
             "exploitable": False},
            {"file": "b.py", "line": 5, "vuln_class": "pickle-deserialization",
             "exploitable": True},
        ]}
        result = _fake_result([
            _finding("c1", "a.py", 10, "path-traversal"),          # TP
            _finding("c2", "a.py", 21, "path-traversal"),          # FP (±1 line)
            _finding("c3", "zzz.py", 1, "path-traversal"),         # spurious FP
        ])  # b.py exploitable entry unmatched → FN
        scored = score_ablation_case(case, result)
        self.assertEqual((scored["tp"], scored["fp"], scored["fn"]), (1, 2, 1))
        self.assertEqual(scored["correct_rejections"], 0)
        self.assertEqual(len(scored["spurious_findings"]), 1)
        totals = aggregate_ablation([scored], 3.0)
        self.assertAlmostEqual(totals["precision"], 1 / 3, places=3)
        self.assertAlmostEqual(totals["recall"], 1 / 2, places=3)

    def test_safe_entry_without_finding_is_tn_not_fp(self):
        case = {"case_id": "fake", "ground_truth": [
            {"file": "a.py", "line": 10, "vuln_class": "path-traversal",
             "exploitable": False}]}
        scored = score_ablation_case(case, _fake_result([]))
        self.assertEqual((scored["tp"], scored["fp"], scored["fn"]), (0, 0, 0))
        self.assertEqual(scored["entries"][0]["outcome"], "tn-no-finding")

    def test_comparison_renderer_states_prover_effect(self):
        doc = {"corpus": "c", "corpus_version": 1, "cases": [],
               "totals": {"cases": 0, "findings": 9, "tp": 5, "fp": 4, "fn": 1,
                          "correct_rejections": 0, "precision": 0.5556,
                          "recall": 0.8333, "wall_time_s_total": 10.0,
                          "wall_time_s_mean_per_case": 0.8}}
        full = {"totals": {"precision": 1.0, "recall": 0.8333, "fp": 0,
                           "correct_rejections": 4, "decided_rate": 1.0,
                           "wall_time_s_mean_per_case": 10.1}}
        md = render_ablation_summary_md(doc, "t", full)
        self.assertIn("Without Prover", md)
        self.assertIn("100% of the false alarms", md)


class AblationRunTest(unittest.TestCase):
    def test_two_cases_findings_without_verdicts(self):
        with tempfile.TemporaryDirectory() as tmp:
            doc = run_ablation(CORPUS_DIR, Path(tmp) / "work", Path(tmp) / "out",
                               case_ids=["py-trav-vuln", "py-trav-safe-realpath"])
        by_id = {c["case_id"]: c for c in doc["cases"]}
        # The vulnerable sink is found (TP); the safe realpath sink is
        # also reported — with no Prover, nothing can kill it (FP).
        self.assertEqual(by_id["py-trav-vuln"]["tp"], 1)
        self.assertEqual(by_id["py-trav-safe-realpath"]["fp"], 1)
        self.assertEqual(doc["totals"]["correct_rejections"], 0)


if __name__ == "__main__":
    unittest.main()
