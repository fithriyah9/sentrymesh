"""Day-4 tests (stdlib unittest only).

Two tiers, mirroring the build's honesty split:

* **Pure-logic tests** — Blue's patch transforms on synthetic source
  strings, SARIF structure, PR-draft rendering, tournament schemas,
  Red's variant planning. Nothing here imports or executes target
  code; these run anywhere.
* **Sandbox tournament tests** — the full gate against the Day-2 e2e
  fixtures, executed through the SandboxManager. These carry the
  *expected* tournament arc (including the JS symlink break of the
  resolve-only first patch) as assertions: if reality disagrees, the
  test failure is the measurement arguing back.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from sentrymesh.outputs.github import (branch_name_for, render_pr_body,
                                        render_pr_comment, write_pr_draft)
from sentrymesh.outputs.sarif import build_sarif
from sentrymesh.schemas import (Claim, LedgerEntry, PatchAttempt, PoCResult,
                                RedAttempt, SchemaError, TournamentResult, Verdict)
from sentrymesh.stage0.normalize import Candidate
from sentrymesh.tournament import blue
from sentrymesh.tournament.red import sink_entry, variants_for, wrapper_entry

ROOT = Path(__file__).resolve().parent.parent
E2E_PY = ROOT / "tests" / "e2e_targets" / "target_py"
E2E_JS = ROOT / "tests" / "e2e_targets" / "target_js"

PY_VULN = '''import os
from pathlib import Path

STORAGE_ROOT = str(Path(__file__).resolve().parent / "storage")


def download(name):
    target = os.path.join(STORAGE_ROOT, name)
    with open(target, "r", encoding="utf-8") as fh:
        return fh.read()


def dispatch(params):
    return download(params.get("name", "hello.txt"))
'''

PY_PICKLE = '''import json
import pickle


def restore_blob(data):
    return pickle.loads(data)


def blob_user(data):
    blob = restore_blob(data)
    return blob.get("user", "anonymous")
'''

JS_VULN = """'use strict';
const fs = require('fs');
const path = require('path');

const ROOT = __dirname + '/storage';

function serveFile(rel) {
  const p = path.join(ROOT, rel);
  return fs.readFileSync(p, 'utf8');
}

function route(query) {
  return serveFile(query.name || 'hello.txt');
}

module.exports = { serveFile, route };
"""


def claim(cid, vuln_class, file, line):
    return Claim(claim_id=cid, vuln_class=vuln_class, file=file, line=line,
                 description="test claim", severity="high", code_slice="")


class BluePatchTest(unittest.TestCase):
    def test_py_traversal_rev1(self):
        out = blue.make_patch(claim("c1", "path-traversal", "fileserver.py", 9), PY_VULN, 1)
        self.assertTrue(out.ok, out.problem)
        self.assertEqual(out.strategy, "realpath-containment")
        self.assertIn("_sm_contained_join(STORAGE_ROOT, name)", out.patched_source)
        self.assertIn("os.path.realpath", out.patched_source)
        self.assertIn("commonpath", out.patched_source)
        compile(out.patched_source, "patched.py", "exec")  # must stay valid Python
        self.assertIn("+", out.diff)
        self.assertIn("download", out.rationale)

    def test_py_traversal_rev2_denies_absolute(self):
        out = blue.make_patch(claim("c1", "path-traversal", "fileserver.py", 9), PY_VULN, 2)
        self.assertTrue(out.ok, out.problem)
        self.assertIn("os.path.isabs", out.patched_source)

    def test_py_traversal_no_join_no_patch(self):
        out = blue.make_patch(claim("c1", "path-traversal", "x.py", 2),
                              "import os\n\ndef f():\n    return 1\n", 1)
        self.assertFalse(out.ok)
        self.assertTrue(out.problem)

    def test_py_pickle_rev1(self):
        out = blue.make_patch(claim("c2", "pickle-deserialization", "blobstore.py", 6),
                              PY_PICKLE, 1)
        self.assertTrue(out.ok, out.problem)
        self.assertEqual(out.strategy, "restricted-unpickler")
        self.assertIn("_sm_safe_loads(data)", out.patched_source)
        self.assertIn("find_class", out.patched_source)
        compile(out.patched_source, "patched.py", "exec")

    def test_js_rev1_resolve_rev2_realpath(self):
        c = claim("c3", "js-path-traversal", "static_server.js", 8)
        out1 = blue.make_patch(c, JS_VULN, 1)
        self.assertTrue(out1.ok, out1.problem)
        self.assertIn("path.resolve(p)", out1.patched_source)
        self.assertIn("fs.readFileSync(_smResolved", out1.patched_source)
        out2 = blue.make_patch(c, JS_VULN, 2)
        self.assertTrue(out2.ok, out2.problem)
        self.assertIn("fs.realpathSync(p)", out2.patched_source)

    def test_js_no_pattern_no_patch(self):
        out = blue.make_patch(claim("c3", "js-path-traversal", "x.js", 1),
                              "function f() { return 1; }\n", 1)
        self.assertFalse(out.ok)


class RedPlanTest(unittest.TestCase):
    def test_traversal_variants_include_symlink_and_wrapper(self):
        ids = [v.variant_id for v in variants_for(claim("c", "path-traversal", "f.py", 1))]
        self.assertIn("red-symlink-escape", ids)
        self.assertIn("red-standard-wrapper", ids)
        self.assertGreaterEqual(len(ids), 4)

    def test_pickle_variants(self):
        ids = [v.variant_id for v in variants_for(
            claim("c", "pickle-deserialization", "f.py", 1))]
        self.assertEqual(len(ids), 3)
        self.assertIn("red-reduce-os-system", ids)

    def test_entry_planning_on_synthetic_sources(self):
        c = claim("c", "path-traversal", "fileserver.py", 10)
        self.assertEqual(sink_entry(c, PY_VULN), "download")
        self.assertEqual(wrapper_entry(c, PY_VULN, "download"), "dispatch")
        cj = claim("c", "js-path-traversal", "static_server.js", 10)
        self.assertEqual(sink_entry(cj, JS_VULN), "serveFile")
        self.assertEqual(wrapper_entry(cj, JS_VULN, "serveFile"), "route")


def _poc(hit=True):
    return PoCResult(exit_code=0, stdout="", stderr="", canary_hit=hit,
                     duration_s=0.1, transcript="t", sandbox_backend="prover-lite",
                     canary_location="stdout" if hit else "")


def _confirmed_entry():
    c = claim("tgt-file-py-1", "path-traversal", "fileserver.py", 15)
    return LedgerEntry(claim=c, poc=_poc(), verdict=Verdict.CONFIRMED,
                       reason="canary observed", attempts=[_poc()])


def _graduated_result():
    attempt = PatchAttempt(
        claim_id="tgt-file-py-1", revision=1, strategy="realpath-containment",
        patched_file="fileserver.py", diff="--- a\n+++ b\n@@ -1 +1 @@\n",
        rationale="contain the join", original_poc_held=True,
        red_attempts=[RedAttempt(variant_id="red-symlink-escape", technique="symlink",
                                 entry="download", canary_hit=False, ran_clean=True,
                                 detail="canary not reached")],
        functional_ok=True, functional_detail="benign-read: ok",
        tests_status="no runnable test suite in target (disclosed)",
        graduated=True, gate_failures=[])
    return TournamentResult(claim_id="tgt-file-py-1", target="target_py",
                            attempts=[attempt], baseline_attempts=[],
                            graduated=True, graduated_revision=1)


class OutputTest(unittest.TestCase):
    def test_sarif_structure(self):
        cand = Candidate(candidate_id="t-cand-001", source_tool="semgrep",
                         rule_id="py-path", label="path-traversal",
                         file="fileserver.py", line=15, severity="high",
                         description="join with user input", refs=["path-traversal"])
        doc = build_sarif("target_py", [cand], [_confirmed_entry()])
        self.assertEqual(doc["version"], "2.1.0")
        run = doc["runs"][0]
        self.assertEqual(len(run["results"]), 2)
        self.assertTrue(any(r["id"] == "semgrep/path-traversal"
                            for r in run["tool"]["driver"]["rules"]))
        prover_result = next(r for r in run["results"]
                             if r["properties"].get("origin") == "prover")
        self.assertEqual(prover_result["properties"]["verdict"], "confirmed-with-evidence")
        self.assertEqual(prover_result["level"], "error")
        json.dumps(doc)  # must be JSON-serializable

    def test_pr_draft_round_trip(self):
        entry, result = _confirmed_entry(), _graduated_result()
        self.assertTrue(branch_name_for(entry.claim.claim_id).startswith("sentrymesh/fix-"))
        body = render_pr_body(entry, result)
        self.assertIn("fileserver.py:15", body)
        self.assertIn("Counter-attack", body)
        self.assertIn("no runnable test suite", body)
        with tempfile.TemporaryDirectory() as td:
            draft = write_pr_draft(Path(td), entry, result)
            self.assertEqual(draft["status"], "local-draft-not-pushed")
            for f in ("pr-draft.json", "pr-body.md", "fix.patch"):
                self.assertTrue((Path(td) / f).is_file(), f)
        comment = render_pr_comment("target_py", [entry], [result])
        self.assertIn("patch graduated at revision 1", comment)

    def test_tournament_schema_round_trip_and_rules(self):
        result = _graduated_result()
        back = TournamentResult.from_dict(result.to_dict())
        self.assertEqual(back.graduated_revision, 1)
        self.assertEqual(back.breaking_variants, [])
        # A "graduated" patch that a Red variant broke is a schema
        # violation at construction time — the lie cannot be recorded.
        with self.assertRaises(SchemaError):
            PatchAttempt(
                claim_id="x", revision=1, strategy="s", patched_file="f",
                diff="d", rationale="r", original_poc_held=True,
                red_attempts=[RedAttempt(variant_id="v", technique="t", entry="e",
                                         canary_hit=True, ran_clean=True, detail="hit")],
                functional_ok=True, graduated=True)


class SandboxTournamentTest(unittest.TestCase):
    """Full gate against the e2e fixtures (runs the sandbox; the
    parent/build runner executes this tier)."""

    def _run_one(self, target_dir, claim_obj):
        from sentrymesh.prover.prover import Prover
        from sentrymesh.sandbox.manager import SandboxManager
        from sentrymesh.tournament.gate import Tournament
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            sandbox = SandboxManager(backend="auto")
            prover = Prover(sandbox, work / "prover")
            entry = prover.prove(claim_obj, target_dir)
            self.assertEqual(entry.verdict, Verdict.CONFIRMED, entry.reason)
            tournament = Tournament(sandbox, work / "tournament")
            return tournament.run(target_dir.name, target_dir, entry).result

    def test_python_traversal_patch_graduates(self):
        result = self._run_one(E2E_PY, claim(
            "target-py-path-traversal-fileserver-py-15",
            "path-traversal", "fileserver.py", 15))
        self.assertTrue(result.graduated, result.to_dict())
        self.assertEqual(result.graduated_revision, 1)
        self.assertEqual(result.breaking_variants, [])

    def test_python_pickle_patch_graduates(self):
        result = self._run_one(E2E_PY, claim(
            "target-py-pickle-deserialization-blobstore-py-11",
            "pickle-deserialization", "blobstore.py", 11))
        self.assertTrue(result.graduated, result.to_dict())

    def test_js_patch_breaks_on_symlink_then_revision2_holds(self):
        result = self._run_one(E2E_JS, claim(
            "target-js-js-path-traversal-static-server-js-13",
            "js-path-traversal", "static_server.js", 13))
        self.assertIn("red-symlink-escape", result.breaking_variants)
        self.assertTrue(result.graduated, result.to_dict())
        self.assertEqual(result.graduated_revision, 2)


if __name__ == "__main__":
    unittest.main()
