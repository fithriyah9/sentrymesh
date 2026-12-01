"""Day-1 unit and integration tests (stdlib unittest only)."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from sentrymesh.ledger.store import read_ledger, summarize, write_ledger
from sentrymesh.orchestrator.graph import BudgetEnvelope, Checkpointer, EventLog, Graph, render_trace_html
from sentrymesh.prover.prover import Prover, _force_rmtree
from sentrymesh.sandbox.manager import BudgetExhausted, SandboxLimits, SandboxManager
from sentrymesh.schemas import Claim, LedgerEntry, PoCResult, SchemaError, Verdict

REPO_ROOT = Path(__file__).resolve().parent.parent
DEV_CASES = REPO_ROOT / "tests" / "dev_cases"


class Day1ProofLoopTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.sandbox = SandboxManager(backend="prover-lite")

    def setUp(self) -> None:
        self._tmp = Path(tempfile.mkdtemp(prefix="sm-day1-test-"))

    def tearDown(self) -> None:
        if self._tmp.exists():
            _force_rmtree(self._tmp)

    def test_dev_cases_end_to_end(self) -> None:
        prover = Prover(self.sandbox, self._tmp / "work", max_revisions=3)
        entries: list[LedgerEntry] = []
        for case_dir in sorted(DEV_CASES.glob("case-*")):
            claim = Claim.from_dict(json.loads((case_dir / "claim.json").read_text()))
            expected = json.loads((case_dir / "expected.json").read_text())["expected_verdict"]
            entry = prover.prove(claim, case_dir / "src")
            self.assertEqual(entry.verdict.value, expected, f"{case_dir.name}: {entry.reason}")
            verdict_file = self._tmp / "work" / claim.claim_id / "verdict.json"
            self.assertTrue(verdict_file.is_file())
            reloaded = LedgerEntry.from_dict(json.loads(verdict_file.read_text()))
            self.assertEqual(reloaded.verdict, entry.verdict)
            self.assertIsNotNone(entry.poc)
            self.assertIn(entry.poc.sandbox_backend, ("docker", "prover-lite"))
            entries.append(entry)

        ledger_path = write_ledger(entries, self._tmp / "ledger.json")
        roundtrip = read_ledger(ledger_path)
        self.assertEqual(len(roundtrip), 4)
        summary = summarize(roundtrip)
        self.assertEqual(summary["confirmed"], 3)
        self.assertEqual(summary["refuted"], 1)
        self.assertEqual(summary["unresolved"], 0)
        self.assertEqual(summary["decided_rate"], 1.0)

    def test_revision_recovers_on_base64_pickle_and_wrapper_handler(self) -> None:
        # 1) Base64-encoded pickle fails rev-1 (raw bytes) and confirms on rev-2 (base64 str).
        src = self._tmp / "b64_src"
        src.mkdir()
        (src / "tok.py").write_text(
            "import base64, pickle\n"
            "def load_tok(s):\n"
            "    return pickle.loads(base64.b64decode(s.encode('ascii')))\n"
        )
        claim = Claim(
            claim_id="b64-pickle",
            vuln_class="pickle-deserialization",
            file="tok.py",
            line=3,
            description="base64 pickle loader",
            severity="critical",
            code_slice="return pickle.loads(base64.b64decode(s.encode('ascii')))",
        )
        prover = Prover(self.sandbox, self._tmp / "work_rev", max_revisions=3)
        entry = prover.prove(claim, src)
        self.assertEqual(entry.verdict, Verdict.CONFIRMED)
        self.assertEqual(len(entry.attempts), 2)

        # 2) Claim on wrapper handle_request(params) fails rev-1 (AttributeError, NOT refuted)
        # and confirms on rev-2 (read_file).
        wrap_claim = Claim(
            claim_id="wrap-path",
            vuln_class="path-traversal",
            file="app.py",
            line=14,
            description="handle_request delegates to vulnerable read_file",
            severity="high",
            code_slice="return read_file(params.get('name', 'index.txt'))",
        )
        wrap_entry = prover.prove(wrap_claim, DEV_CASES / "case-01-python-path-traversal" / "src")
        self.assertEqual(wrap_entry.verdict, Verdict.CONFIRMED)
        self.assertEqual(len(wrap_entry.attempts), 2)

    def test_broken_poc_is_unresolved_never_refuted(self) -> None:
        prover = Prover(self.sandbox, self._tmp / "work_broken", max_revisions=3)

        # Missing import + wrong arity across 4 functions -> capped at 3 revisions, unresolved poc-error
        src = self._tmp / "broken_src"
        src.mkdir()
        (src / "bad.py").write_text(
            "def f1(a, b, c):\n    return a + b + c\n"
            "def f2(x, y):\n    return x\n"
            "def f3(p):\n    return p.get('k')['missing']\n"
            "def f4(p):\n    return p\n"
        )
        claim = Claim(
            claim_id="broken-arity",
            vuln_class="path-traversal",
            file="bad.py",
            line=2,
            description="broken target signature",
            severity="medium",
            code_slice="return a + b + c",
        )
        entry = prover.prove(claim, src)
        self.assertEqual(entry.verdict, Verdict.UNRESOLVED)
        self.assertLessEqual(len(entry.attempts), 3)
        self.assertEqual(len(entry.attempts), 3)
        self.assertTrue(entry.reason.startswith("poc-error:"), entry.reason)

        # Import error on module load
        imp_src = self._tmp / "imp_src"
        imp_src.mkdir()
        (imp_src / "app.py").write_text("import nonexistent_third_party_xyz\ndef read_file(p): return open(p).read()\n")
        imp_claim = Claim(
            claim_id="broken-import",
            vuln_class="path-traversal",
            file="app.py",
            line=2,
            description="missing dependency",
            severity="high",
            code_slice="return open(p).read()",
        )
        imp_entry = prover.prove(imp_claim, imp_src)
        self.assertEqual(imp_entry.verdict, Verdict.UNRESOLVED)
        self.assertTrue(imp_entry.reason.startswith("poc-error:"), imp_entry.reason)

        # Timeout is classified as poc-error, never refutation
        fast_sb = SandboxManager(backend="prover-lite", limits=SandboxLimits(timeout_s=1))
        hang_src = self._tmp / "hang_src"
        hang_src.mkdir()
        (hang_src / "app.py").write_text("import time\ndef read_file(p):\n    time.sleep(5)\n")
        hang_claim = Claim(
            claim_id="broken-timeout",
            vuln_class="path-traversal",
            file="app.py",
            line=3,
            description="hanging target",
            severity="low",
            code_slice="time.sleep(5)",
        )
        hang_entry = Prover(fast_sb, self._tmp / "work_hang", max_revisions=1).prove(hang_claim, hang_src)
        self.assertEqual(hang_entry.verdict, Verdict.UNRESOLVED)
        self.assertIn("timeout", hang_entry.reason)
        self.assertTrue(hang_entry.reason.startswith("poc-error:"))

    def test_schema_and_budget_guards(self) -> None:
        claim = Claim(
            claim_id="c1",
            vuln_class="path-traversal",
            file="app.py",
            line=1,
            description="d",
            severity="low",
            code_slice="x",
        )
        poc_no_hit = PoCResult(
            exit_code=0,
            stdout="",
            stderr="",
            canary_hit=False,
            duration_s=0.1,
            transcript="t",
            sandbox_backend="prover-lite",
        )
        with self.assertRaises(SchemaError):
            LedgerEntry(claim=claim, poc=poc_no_hit, verdict=Verdict.CONFIRMED, reason="bad")
        with self.assertRaises(SchemaError):
            LedgerEntry(claim=claim, poc=poc_no_hit, verdict=Verdict.REFUTED, counter_evidence=[], reason="bad")

        # Anti-self-confirm: PoC source cannot embed canary token
        tgt = self._tmp / "t"
        scr = self._tmp / "s"
        tgt.mkdir()
        with self.assertRaises(ValueError):
            self.sandbox.run(
                language="python",
                poc_source="print('SMCANARY-1234')",
                target_dir=tgt,
                scratch_dir=scr,
                canary_token="SMCANARY-1234",
            )

        # Budget cap degrades gracefully to unresolved
        capped = SandboxManager(backend="prover-lite", max_runs=0)
        with self.assertRaises(BudgetExhausted):
            capped.run(language="python", poc_source="print(1)", target_dir=tgt, scratch_dir=scr, canary_token="TOK")
        b_entry = Prover(
            SandboxManager(backend="prover-lite", max_runs=0), self._tmp / "work_budget"
        ).prove(
            Claim.from_dict(json.loads((DEV_CASES / "case-01-python-path-traversal" / "claim.json").read_text())),
            DEV_CASES / "case-01-python-path-traversal" / "src",
        )
        self.assertEqual(b_entry.verdict, Verdict.UNRESOLVED)
        self.assertIn("budget", b_entry.reason)

    def test_orchestrator_checkpoint_resume(self) -> None:
        db = Checkpointer(self._tmp / "ckpt.db")
        ev = EventLog(self._tmp / "events.jsonl", job_id="job-1")
        calls = {"s1": 0, "s2": 0}
        fail_s2 = True

        def step1(_st: dict) -> dict:
            calls["s1"] += 1
            return {"v": 42}

        def step2(st: dict) -> dict:
            calls["s2"] += 1
            if fail_s2:
                raise RuntimeError("boom")
            return {"v2": st["step1"]["v"] + 1}

        g1 = Graph("job-1", [("step1", step1), ("step2", step2)], db, ev, BudgetEnvelope())
        with self.assertRaises(RuntimeError):
            g1.run()
        self.assertEqual(calls, {"s1": 1, "s2": 1})

        fail_s2 = False
        g2 = Graph("job-1", [("step1", step1), ("step2", step2)], db, ev, BudgetEnvelope())
        out = g2.run()
        self.assertEqual(calls, {"s1": 1, "s2": 2})  # step1 restored from SQLite checkpoint!
        self.assertEqual(out["step2"], {"v2": 43})
        trace_path = render_trace_html(ev.read(), self._tmp / "trace.html")
        self.assertIn("step_resumed", trace_path.read_text())


if __name__ == "__main__":
    unittest.main()
