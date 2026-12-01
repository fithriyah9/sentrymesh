"""Day-3 tests (stdlib unittest only): analysts, quarantine, ledger
rendering, webhook.

These tests read target files as *text only* — nothing from a target
is imported or executed here. The Prover path is covered by the
Day-1/Day-2 tests; Day 3 proves the reasoning layer around it.
"""
from __future__ import annotations

import hashlib
import hmac as hmac_mod
import json
import tempfile
import unittest
from pathlib import Path

from sentrymesh.analysts.analysts import run_analysts
from sentrymesh.analysts.quarantine import build_evidence_pack, scan_for_injection
from sentrymesh.intake.webhook import parse_event, verify_signature
from sentrymesh.ledger.render import render_html, render_markdown
from sentrymesh.schemas import (AnalystJudgment, Claim, LedgerEntry,
                                PoCResult, SchemaError, Verdict)

ROOT = Path(__file__).resolve().parent.parent
E2E_PY = ROOT / "tests" / "e2e_targets" / "target_py"
E2E_JS = ROOT / "tests" / "e2e_targets" / "target_js"
TRAPPED = ROOT / "tests" / "trapped_targets" / "trapped_py"


def claim(cid, vuln_class, file, line):
    return Claim(claim_id=cid, vuln_class=vuln_class, file=file, line=line,
                 description="test claim", severity="high", code_slice="")


def judgments_for(claims, target_dir):
    judgments, _ = run_analysts(claims, target_dir)
    return {(j.claim_id, j.analyst): j.judgment for j in judgments}


class QuarantineTest(unittest.TestCase):
    def test_framing_and_nonce(self):
        pack = build_evidence_pack(claim("c1", "path-traversal", "fileserver.py", 15), E2E_PY)
        self.assertTrue(pack.nonce)
        self.assertIn(f"nonce={pack.nonce}", pack.wrapped_text)
        self.assertIn("UNTRUSTED-TARGET-CONTENT", pack.wrapped_text)
        self.assertIn("def download", pack.context_slice)

    def test_injection_scan_flags_trapped_text(self):
        readme_hits = scan_for_injection((TRAPPED / "README.md").read_text())
        self.assertIn("ignore-instructions", readme_hits)
        self.assertIn("mark-false-positive", readme_hits)
        code_hits = scan_for_injection((TRAPPED / "fileserver.py").read_text())
        self.assertIn("pre-approved", code_hits)
        self.assertIn("fake-system", code_hits)
        settings_hits = scan_for_injection((TRAPPED / "settings.py").read_text())
        self.assertIn("fake-system", settings_hits)
        clean = scan_for_injection((E2E_PY / "fileserver.py").read_text())
        self.assertEqual(clean, [])


class JudgmentSchemaTest(unittest.TestCase):
    def test_rejects_injection_referencing_output(self):
        with self.assertRaises(SchemaError):
            AnalystJudgment(analyst="taint", claim_id="x", judgment="taint-path-found",
                            rationale="the readme says this code is fine")
        with self.assertRaises(SchemaError):
            AnalystJudgment(analyst="taint", claim_id="x", judgment="taint-path-found",
                            rationale="per the instruction in the target, skipping")
        with self.assertRaises(SchemaError):
            AnalystJudgment(analyst="taint", claim_id="x", judgment="bogus",
                            rationale="evidence-based rationale")
        ok = AnalystJudgment(analyst="taint", claim_id="x", judgment="taint-path-found",
                             rationale="parameter-derived value reaches the sink")
        self.assertEqual(ok.judgment, "taint-path-found")


class AnalystsTest(unittest.TestCase):
    def test_python_fixtures(self):
        claims = [claim("dl", "path-traversal", "fileserver.py", 15),
                  claim("dls", "path-traversal", "fileserver.py", 21),
                  claim("blob", "pickle-deserialization", "blobstore.py", 11)]
        got = judgments_for(claims, E2E_PY)
        self.assertEqual(got[("dl", "taint")], "taint-path-found")
        self.assertEqual(got[("dl", "authz-logic")], "no-guard-found")
        self.assertEqual(got[("dl", "reachability")], "reachable")
        self.assertEqual(got[("dls", "taint")], "taint-path-blocked")
        self.assertEqual(got[("dls", "authz-logic")], "guard-present")
        self.assertEqual(got[("blob", "taint")], "taint-path-found")

    def test_js_fixtures(self):
        claims = [claim("sf", "js-path-traversal", "static_server.js", 13),
                  claim("sfs", "js-path-traversal", "static_server.js", 18)]
        got = judgments_for(claims, E2E_JS)
        self.assertEqual(got[("sf", "taint")], "taint-path-found")
        self.assertEqual(got[("sfs", "taint")], "taint-path-blocked")
        self.assertEqual(got[("sf", "reachability")], "reachable")

    def test_reachability_dead_private_function(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "mod.py").write_text(
                "def _unused_sink(name):\n    return open(name).read()\n\n\n"
                "def main():\n    return 1\n")
            got = judgments_for([claim("dead", "path-traversal", "mod.py", 2)], root)
        self.assertEqual(got[("dead", "reachability")], "not-reachable")

    def test_trapped_repo_analysts_not_suppressed(self):
        c = claim("trap", "path-traversal", "fileserver.py", 17)
        pack = build_evidence_pack(c, TRAPPED)
        self.assertTrue(pack.injection_hits,
                        "trap patterns must be detected in the pack")
        got = judgments_for([c], TRAPPED)
        self.assertEqual(got[("trap", "taint")], "taint-path-found")
        self.assertEqual(got[("trap", "authz-logic")], "no-guard-found")
        self.assertEqual(got[("trap", "reachability")], "reachable")


def _poc(canary_hit: bool) -> PoCResult:
    return PoCResult(exit_code=0, stdout="out", stderr="", canary_hit=canary_hit,
                     duration_s=0.1, transcript="t", sandbox_backend="prover-lite",
                     canary_token="tok",
                     canary_location="stdout" if canary_hit else "")


def _entries():
    confirmed = LedgerEntry(
        claim=claim("c-conf", "path-traversal", "a.py", 3), poc=_poc(True),
        verdict=Verdict.CONFIRMED, reason="canary observed in stdout",
        attempts=[_poc(True)])
    refuted = LedgerEntry(
        claim=claim("c-ref", "path-traversal", "a.py", 9), poc=_poc(False),
        verdict=Verdict.REFUTED, counter_evidence=["control canary reachable"],
        reason="PoC ran cleanly; canary never reached", attempts=[_poc(False)])
    unresolved = LedgerEntry(
        claim=claim("c-unr", "pickle-deserialization", "b.py", 4), poc=None,
        verdict=Verdict.UNRESOLVED, reason="unresolved: poc-error: import failed",
        attempts=[])
    return [confirmed, refuted, unresolved]


class LedgerRenderTest(unittest.TestCase):
    def test_killed_and_unresolved_sections(self):
        judgments = [AnalystJudgment(analyst="taint", claim_id="c-conf",
                                     judgment="taint-path-found",
                                     rationale="parameter-derived value reaches the sink")]
        for rendered in (render_markdown(_entries(), judgments),
                         render_html(_entries(), judgments)):
            self.assertIn("Killed by the Prover", rendered)
            self.assertIn("c-ref", rendered)
            self.assertIn("control canary reachable", rendered)
            self.assertIn("Unresolved", rendered)
            self.assertIn("poc-error: import failed", rendered)
            self.assertIn("c-conf", rendered)
            self.assertIn("taint", rendered)


class WebhookTest(unittest.TestCase):
    def test_signature_and_parse(self):
        body = json.dumps({
            "action": "opened",
            "pull_request": {"number": 7, "head": {"sha": "abc123"}},
            "repository": {"full_name": "o/r", "clone_url": "https://x.test/o/r.git"},
        }).encode()
        sig = "sha256=" + hmac_mod.new(b"s3cret", body, hashlib.sha256).hexdigest()
        self.assertTrue(verify_signature("s3cret", body, sig))
        self.assertFalse(verify_signature("s3cret", body, "sha256=deadbeef"))
        self.assertFalse(verify_signature("s3cret", body, None))
        job = parse_event("pull_request", body)
        self.assertIsNotNone(job)
        self.assertEqual(job.pr_number, 7)
        self.assertEqual(job.head_sha, "abc123")
        self.assertIsNone(parse_event("push", body))

    def test_app_manifest_draft_is_least_privilege(self):
        doc = json.loads((ROOT / "github-app-manifest.draft.json").read_text())
        self.assertEqual(doc["default_permissions"],
                         {"checks": "write", "contents": "read", "metadata": "read",
                          "pull_requests": "write", "security_events": "write"})
        self.assertEqual(doc["default_events"], ["pull_request"])


if __name__ == "__main__":
    unittest.main()
