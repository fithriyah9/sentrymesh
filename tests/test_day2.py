"""Day-2 unit + integration tests (stdlib unittest only).

Unit tests cover intake, the Stage-0 normalizer and claim promotion with
synthetic tool findings. The integration test runs the real pipeline
(Intake -> Stage 0 -> Claims -> Prover) over the bundled e2e fixtures in
``tests/e2e_targets/`` and asserts the ground-truth verdicts; it is
skipped if any of the three scanner binaries is unavailable.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from sentrymesh.intake.intake import intake_target
from sentrymesh.ledger.store import summarize
from sentrymesh.prover.prover import Prover, _force_rmtree
from sentrymesh.sandbox.manager import SandboxManager
from sentrymesh.schemas import Verdict
from sentrymesh.stage0 import scanners
from sentrymesh.stage0.claims import candidates_to_claims
from sentrymesh.stage0.normalize import normalize
from sentrymesh.stage0.scanners import RawFinding, run_stage0

REPO_ROOT = Path(__file__).resolve().parent.parent
E2E_TARGETS = REPO_ROOT / "tests" / "e2e_targets"

EXPECTED = {
    ("target_py", "fileserver.py", 15): Verdict.CONFIRMED,
    ("target_py", "fileserver.py", 21): Verdict.REFUTED,
    ("target_py", "blobstore.py", 11): Verdict.CONFIRMED,
    ("target_js", "static_server.js", 13): Verdict.CONFIRMED,
    ("target_js", "static_server.js", 18): Verdict.REFUTED,
}


class IntakeTests(unittest.TestCase):
    def test_local_dir_snapshot_and_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "src"
            (src / "pkg").mkdir(parents=True)
            (src / "pkg" / "mod.py").write_text("x = 1\n")
            (src / "pkg" / "__pycache__").mkdir()
            (src / "pkg" / "__pycache__" / "mod.pyc").write_bytes(b"\x00")
            out = Path(td) / "ws"
            result = intake_target(str(src), out, "job-1")
            self.assertEqual(result.files, ["pkg/mod.py"])  # __pycache__ excluded
            self.assertTrue((out / "job-1" / "manifest.json").is_file())
            self.assertEqual(result.scope["mode"], "full-tree")


class NormalizeClaimsTests(unittest.TestCase):
    def _findings(self) -> list[RawFinding]:
        return [
            RawFinding(tool="semgrep", rule_id="sm-python-pickle-loads", file="blob.py",
                       line=3, message="pickle", severity="high",
                       refs=["pickle-deserialization"]),
            RawFinding(tool="gitleaks", rule_id="private-key", file="cfg.py",
                       line=1, message="secret", severity="high"),
            RawFinding(tool="osv-scanner", rule_id="PyPI:pyyaml@5.1", file="requirements.txt",
                       line=1, message="vuln dep", severity="high", refs=["CVE-0000-0001"]),
        ]

    def test_labels_and_provable_split(self) -> None:
        cands = normalize(self._findings(), "tgt")
        by_tool = {c.source_tool: c for c in cands}
        self.assertEqual(by_tool["semgrep"].label, "pickle-deserialization")
        self.assertTrue(by_tool["semgrep"].provable)
        self.assertEqual(by_tool["gitleaks"].label, "hardcoded-secret")
        self.assertFalse(by_tool["gitleaks"].provable)
        self.assertEqual(by_tool["osv-scanner"].label, "vulnerable-dependency")
        self.assertEqual(by_tool["osv-scanner"].refs, ["CVE-0000-0001"])

    def test_claim_promotion_reads_code_slice(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "blob.py").write_text("import pickle\n\ndef load(b):\n    return pickle.loads(b)\n")
            findings = [RawFinding(tool="semgrep", rule_id="sm-python-pickle-loads",
                                   file="blob.py", line=4, message="pickle",
                                   severity="high", refs=["pickle-deserialization"])]
            claims, unprovable = candidates_to_claims(normalize(findings, "tgt"), root, "tgt")
            self.assertEqual(len(claims), 1)
            self.assertEqual(unprovable, [])
            self.assertIn("pickle.loads", claims[0].code_slice)
            self.assertEqual(claims[0].vuln_class, "pickle-deserialization")


@unittest.skipUnless(all(Path(p).is_file() for p in
                         [scanners.gitleaks_bin(), scanners.osv_scanner_bin(), scanners.semgrep_bin()]),
                     "stage-0 scanner binaries not installed")
class Day2EndToEndTests(unittest.TestCase):
    def test_e2e_targets_gate(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="sm-day2-test-"))
        try:
            sandbox = SandboxManager(backend="prover-lite")
            all_entries = []
            for target in sorted(E2E_TARGETS.glob("target_*")):
                intake = intake_target(str(target), tmp / "ws", f"test-{target.name}")
                scans = run_stage0(intake.target_dir, tmp / "stage0" / target.name)
                self.assertEqual({s.tool for s in scans},
                                 {"gitleaks", "osv-scanner", "semgrep"})
                for scan in scans:
                    self.assertIsNone(scan.error, f"{target.name}/{scan.tool}: {scan.error}")
                    if (scan.tool, target.name) == ("gitleaks", "target_js"):
                        # keys.js carried a fabricated format-valid Stripe
                        # test token until 2026-12-03; it was replaced with a
                        # non-matching placeholder after GitHub secret
                        # scanning flagged it in the public repo, so gitleaks
                        # now legitimately finds nothing in target_js.
                        continue
                    self.assertGreater(len(scan.findings), 0, f"{target.name}/{scan.tool} found nothing")
                candidates = normalize([f for s in scans for f in s.findings], target.name)
                claims, _unprovable = candidates_to_claims(candidates, intake.target_dir, target.name)
                self.assertEqual(len(claims), {"target_py": 3, "target_js": 2}[target.name],
                                 f"{target.name}: unexpected claim set "
                                 f"{[c.claim_id for c in claims]}")
                prover = Prover(sandbox, tmp / "prover" / target.name, max_revisions=3)
                for claim in claims:
                    entry = prover.prove(claim, intake.target_dir)
                    all_entries.append(entry)
                    expected = EXPECTED.get((target.name, claim.file, claim.line))
                    self.assertIsNotNone(expected, f"unexpected claim {claim.claim_id}")
                    self.assertEqual(entry.verdict, expected,
                                     f"{claim.claim_id}: {entry.reason}")
            summary = summarize(all_entries)
            self.assertEqual(summary["claims"], 5)
            self.assertGreaterEqual(summary["decided_rate"], 0.5)
        finally:
            _force_rmtree(tmp)


if __name__ == "__main__":
    unittest.main()
