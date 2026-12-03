"""Day-5 tests: CLI surface, benchmark corpus integrity, scoring math.

Two tiers, same split as Days 3–4:

* Pure-logic tests (this file's first three classes) — argument
  parsing, manifest/ground-truth consistency (the labelled line must
  actually contain the sink pattern; reading fixture *text* only),
  and the benchmark scoring definitions exercised on synthetic
  pipeline results. These run anywhere.
* ``SandboxBenchmarkTest`` — executes the real pipeline (and with it,
  target code inside the sandbox) over one corpus case plus the CLI
  end to end. Parent-run tier, like the earlier days' sandbox tiers.
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
CORPUS_DIR = REPO_ROOT / "tests" / "bench_cases"

from sentrymesh.benchmark import aggregate, load_manifest, score_case
from sentrymesh.cli import build_parser
from sentrymesh.pipeline import format_summary_block, human_summary

SINK_TOKENS = {
    "path-traversal": "os.path.join",
    "pickle-deserialization": "pickle.loads",
    "js-path-traversal": "path.join",
}
# A ground-truth entry may carry its own "sink_token" when the line
# Stage-0 flags is not the class's canonical shape — e.g. a taint
# rule reports the open() sink line rather than the construction
# line, pickle.load (Superset CVE snapshot) instead of pickle.loads,
# the Unpickler chain, pathlib construction, JS template literals.
# The override is per-entry and explicit in the manifest, so the
# check stays a real consistency check, not a rubber stamp.


def _fake_result(claims, tournament=None):
    confirmed = sum(1 for c in claims if c["verdict"] == "confirmed-with-evidence")
    refuted = sum(1 for c in claims if c["verdict"] == "refuted-with-evidence")
    unresolved = sum(1 for c in claims if c["verdict"] == "unresolved")
    total = len(claims)
    return {
        "target": "fake", "claims": claims, "tournament": tournament or [],
        "candidate_counts": {"total": total, "provable": total, "unprovable": 0},
        "summary": {"claims": total, "confirmed": confirmed, "refuted": refuted,
                    "unresolved": unresolved,
                    "decided_rate": round((confirmed + refuted) / total, 4) if total else 0.0},
        "injection_by_file": {},
    }


class CliSurfaceTest(unittest.TestCase):
    def test_parser_accepts_path_and_options(self):
        args = build_parser().parse_args(
            ["some/repo", "--out-dir", "out", "--work-root", "work"])
        self.assertEqual(args.target, "some/repo")
        self.assertEqual(str(args.out_dir), "out")

    def test_parser_accepts_git_url(self):
        args = build_parser().parse_args(["https://github.com/x/y.git"])
        self.assertEqual(args.target, "https://github.com/x/y.git")

    def test_human_summary_and_block(self):
        result = _fake_result([
            {"claim_id": "c1", "file": "a.py", "line": 3,
             "vuln_class": "path-traversal", "verdict": "confirmed-with-evidence"},
            {"claim_id": "c2", "file": "a.py", "line": 9,
             "vuln_class": "path-traversal", "verdict": "refuted-with-evidence"},
        ], tournament=[{"graduated": True}, {"graduated": False}])
        result.update({"scanner_counts": {"semgrep": 2},
                       "scanner_errors": {}, "injection_by_file": {"a.py": ["x"]}})
        summary = human_summary(result)
        self.assertEqual(summary["decided_rate"], 1.0)
        self.assertEqual(summary["patches_graduated"], 1)
        block = format_summary_block(summary, Path("runs/x"))
        self.assertIn("confirmed-with-evidence", block)
        self.assertIn("quarantined", block)


class CorpusIntegrityTest(unittest.TestCase):
    def test_manifest_cases_exist_and_labels_point_at_sinks(self):
        manifest = load_manifest(CORPUS_DIR)
        self.assertGreaterEqual(len(manifest["cases"]), 10)
        for case in manifest["cases"]:
            case_dir = CORPUS_DIR / case["dir"]
            self.assertTrue(case_dir.is_dir(), case["case_id"])
            for entry in case["ground_truth"]:
                lines = (case_dir / entry["file"]).read_text().splitlines()
                line_text = lines[entry["line"] - 1]
                if entry.get("expected_outcome") == "missed-no-candidate":
                    self.assertNotIn("os.path.join(", line_text, case["case_id"])
                else:
                    token = entry.get("sink_token", SINK_TOKENS[entry["vuln_class"]])
                    self.assertIn(token, line_text,
                                  f"{case['case_id']} line {entry['line']}")

    def test_manifest_json_is_canonical(self):
        raw = (CORPUS_DIR / "manifest.json").read_text()
        self.assertEqual(json.loads(raw)["corpus"], "sentrymesh-validation-benchmark")


class ScoringMathTest(unittest.TestCase):
    def _case(self, gt):
        return {"case_id": "t", "ground_truth": gt, "expect_injection_detected": False}

    def test_tp_fp_fn_and_rejection_accounting(self):
        case = self._case([
            {"file": "a.py", "line": 10, "vuln_class": "path-traversal",
             "exploitable": True, "expected_verdict": "confirmed-with-evidence"},
            {"file": "a.py", "line": 20, "vuln_class": "path-traversal",
             "exploitable": False, "expected_verdict": "refuted-with-evidence"},
            {"file": "b.py", "line": 5, "vuln_class": "pickle-deserialization",
             "exploitable": True, "expected_verdict": "confirmed-with-evidence"},
        ])
        result = _fake_result([
            {"claim_id": "k1", "file": "a.py", "line": 10,
             "vuln_class": "path-traversal", "verdict": "confirmed-with-evidence"},
            {"claim_id": "k2", "file": "a.py", "line": 20,
             "vuln_class": "path-traversal", "verdict": "confirmed-with-evidence"},
            # b.py sink never claimed -> fn-missed
        ])
        scored = score_case(case, result)
        self.assertEqual((scored["tp"], scored["fp"], scored["fn"]), (1, 1, 1))
        totals = aggregate([scored], 12.0)
        self.assertEqual(totals["precision"], 0.5)
        self.assertEqual(totals["recall"], 0.5)

    def test_correct_rejection_and_unresolved_fn(self):
        case = self._case([
            {"file": "a.py", "line": 10, "vuln_class": "path-traversal",
             "exploitable": False, "expected_verdict": "refuted-with-evidence"},
            {"file": "b.py", "line": 5, "vuln_class": "pickle-deserialization",
             "exploitable": True, "expected_verdict": "confirmed-with-evidence"},
        ])
        result = _fake_result([
            {"claim_id": "k1", "file": "a.py", "line": 10,
             "vuln_class": "path-traversal", "verdict": "refuted-with-evidence"},
            {"claim_id": "k2", "file": "b.py", "line": 5,
             "vuln_class": "pickle-deserialization", "verdict": "unresolved"},
        ])
        scored = score_case(case, result)
        self.assertEqual(scored["correct_rejections"], 1)
        self.assertEqual(scored["entries"][1]["outcome"], "fn-unresolved")
        self.assertEqual(scored["verdict_hits"], 1)  # only the refuted one matched its label


class SandboxBenchmarkTest(unittest.TestCase):
    """Parent-run tier: real pipeline executions (sandboxed target code)."""

    def test_cli_runs_one_bench_case(self):
        import tempfile

        from sentrymesh.cli import main as cli_main
        with tempfile.TemporaryDirectory() as tmp:
            rc = cli_main([str(CORPUS_DIR / "py-trav-vuln"),
                           "--out-dir", str(Path(tmp) / "out"),
                           "--work-root", str(Path(tmp) / "work")])
            self.assertEqual(rc, 0)
            doc = json.loads((Path(tmp) / "out" / "cli-results.json").read_text())
            self.assertEqual(doc["result"]["summary"]["confirmed"], 1)

    def test_benchmark_two_cases(self):
        import tempfile

        from sentrymesh.benchmark import run_benchmark
        with tempfile.TemporaryDirectory() as tmp:
            doc = run_benchmark(CORPUS_DIR, Path(tmp) / "work", Path(tmp) / "out",
                                case_ids=["py-trav-safe-realpath", "py-json-safe"])
            by_id = {c["case_id"]: c for c in doc["cases"]}
            self.assertEqual(by_id["py-trav-safe-realpath"]["correct_rejections"], 1)
            self.assertEqual(by_id["py-json-safe"]["claims"], 0)


if __name__ == "__main__":
    unittest.main()
