"""The tournament gate (Day 4).

For one confirmed claim:

1. Red runs its whole variant library once against the **original**
   tree (baseline — a variant only proves something about a patch if
   it can fire on the unpatched code).
2. Blue writes patch revision 1 against the original source. The
   patched tree is staged and attacked:
   * the **original PoC** (via the Prover) must stop confirming —
     a REFUTED verdict on the patched tree is the patch holding;
     still-CONFIRMED is a break; UNRESOLVED is inconclusive and the
     gate fails closed;
   * every **Red variant** must execute cleanly and *not* reach the
     canary (a variant that cannot run is a coverage gap and also
     fails the gate — graduating on an untested surface is exactly
     what this product refuses to do; the one exception is a variant
     that is structurally not applicable, e.g. no wrapper exists);
   * **functional probes** must show the benign behaviour still works;
   * the target's **own test suite** runs when one exists; when none
     exists the gate records the disclosure instead of a pass.
3. If revision 1 fails the gate, Blue writes revision 2 (the
   strengthened strategy, still diffed against the original) and the
   attacks repeat. A patch **graduates** only when every gate signal
   passes on the same revision.

Everything is recorded in typed schemas; the gate's failures are
listed verbatim on the PatchAttempt.
"""
from __future__ import annotations

import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

from sentrymesh.prover.prover import Prover, _force_rmtree
from sentrymesh.sandbox.manager import SandboxManager
from sentrymesh.schemas import Claim, LedgerEntry, PatchAttempt, TournamentResult, Verdict
from sentrymesh.tournament import blue
from sentrymesh.tournament.probes import GateProbes
from sentrymesh.tournament.red import RedRunner, sink_entry, variants_for

EventSink = Callable[[str, dict], None]

_NOT_APPLICABLE_PREFIX = "no wrapper entry point"


def _reanchor(claim: Claim, patched_source: str, func_name: str) -> Claim:
    """Re-point a claim at the sink function's line in the *patched* file.

    Blue's patch inserts helper code above the sink, so the original
    claim line no longer names the sink — left as-is, the Prover's
    planner would aim at the helper. The claim keeps its id and class;
    only the line moves, to the sink's definition in the patched text.
    """
    if claim.vuln_class == "js-path-traversal":
        pat = re.compile(r"^\s*(?:export\s+)?(?:async\s+)?function\s+" + re.escape(func_name) +
                         r"\s*\(|^\s*(?:const|let|var)\s+" + re.escape(func_name) + r"\s*=")
    else:
        pat = re.compile(r"^\s*(?:async\s+)?def\s+" + re.escape(func_name) + r"\s*\(")
    for i, ln in enumerate(patched_source.splitlines(), 1):
        if pat.match(ln):
            return Claim(claim_id=claim.claim_id, vuln_class=claim.vuln_class,
                         file=claim.file, line=i, description=claim.description,
                         severity=claim.severity, code_slice=claim.code_slice)
    return claim


@dataclass
class TournamentReport:
    result: TournamentResult
    blue_problems: list = field(default_factory=list)   # revisions Blue could not write
    patched_trees: dict = field(default_factory=dict)   # revision -> staged patched tree


class Tournament:
    def __init__(self, sandbox: SandboxManager, work_root: Path,
                 on_event: Optional[EventSink] = None):
        self.work_root = Path(work_root)
        self.on_event = on_event or (lambda kind, data: None)
        self.prover = Prover(sandbox, self.work_root / "prover", max_revisions=3,
                             on_event=self.on_event)
        self.red = RedRunner(sandbox, self.work_root / "red", on_event=self.on_event)
        self.probes = GateProbes(sandbox, self.work_root / "probes")

    def _stage_patched(self, claim_id: str, revision: int, target_dir: Path,
                       rel_file: str, patched_source: str) -> Path:
        base = self.work_root / "patched" / claim_id / f"rev{revision}"
        if base.exists():
            _force_rmtree(base)
        tree = base / "target"
        shutil.copytree(target_dir, tree, symlinks=True,
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "node_modules"))
        dest = tree / rel_file
        dest.write_text(patched_source)
        return tree

    def run(self, target_name: str, target_dir: Path, entry: LedgerEntry) -> TournamentReport:
        claim = entry.claim
        target_dir = Path(target_dir)
        variants = variants_for(claim)
        self.on_event("tournament_start", {"claim_id": claim.claim_id, "target": target_name,
                                           "variants": [v.variant_id for v in variants]})
        baseline = [self.red.run_variant(claim, v, target_dir, "original") for v in variants]

        original_source = (target_dir / claim.file).read_text(errors="replace")
        attempts: list[PatchAttempt] = []
        blue_problems: list[str] = []
        patched_trees: dict[int, Path] = {}
        graduated, graduated_revision = False, 0

        for revision in (1, 2):
            outcome = blue.make_patch(claim, original_source, revision)
            if not outcome.ok:
                blue_problems.append(f"revision {revision}: {outcome.problem}")
                self.on_event("patch_failed", {"claim_id": claim.claim_id,
                                               "revision": revision, "problem": outcome.problem})
                break
            tree = self._stage_patched(claim.claim_id, revision, target_dir,
                                       claim.file, outcome.patched_source)
            patched_trees[revision] = tree
            self.on_event("patch_written", {"claim_id": claim.claim_id, "revision": revision,
                                            "strategy": outcome.strategy})

            sink = sink_entry(claim, original_source)
            pclaim = _reanchor(claim, outcome.patched_source, sink) if sink else claim
            proved = self.prover.prove(pclaim, tree)
            held = proved.verdict is Verdict.REFUTED
            red_attempts = [self.red.run_variant(pclaim, v, tree, f"rev{revision}")
                            for v in variants]
            functional_ok, functional_detail = self.probes.functional(pclaim, tree)
            tests_status = self.probes.repo_tests(claim, tree)

            failures: list[str] = []
            if proved.verdict is Verdict.CONFIRMED:
                failures.append("original PoC still confirms the claim on the patched tree")
            elif proved.verdict is Verdict.UNRESOLVED:
                failures.append(f"original PoC outcome on the patched tree is inconclusive "
                                f"({proved.reason}) — gate fails closed")
            for a in red_attempts:
                if a.canary_hit:
                    failures.append(f"Red variant {a.variant_id} broke the patch "
                                    f"(canary reached via {a.entry}())")
                elif not a.ran_clean and not a.detail.startswith(_NOT_APPLICABLE_PREFIX):
                    failures.append(f"Red variant {a.variant_id} could not be executed "
                                    f"cleanly — coverage gap ({a.detail})")
            if functional_ok is not True:
                failures.append(f"functional probes did not pass: {functional_detail}")
            if "successful=False" in tests_status:
                failures.append(f"repo test suite did not pass: {tests_status}")

            attempt = PatchAttempt(
                claim_id=claim.claim_id, revision=revision, strategy=outcome.strategy,
                patched_file=claim.file, diff=outcome.diff, rationale=outcome.rationale,
                original_poc_held=held, red_attempts=red_attempts,
                functional_ok=functional_ok, functional_detail=functional_detail,
                tests_status=tests_status,
                graduated=not failures, gate_failures=failures)
            attempts.append(attempt)
            self.on_event("gate_verdict", {"claim_id": claim.claim_id, "revision": revision,
                                           "graduated": attempt.graduated,
                                           "failures": failures})
            if attempt.graduated:
                graduated, graduated_revision = True, revision
                break

        result = TournamentResult(claim_id=claim.claim_id, target=target_name,
                                  attempts=attempts, baseline_attempts=baseline,
                                  graduated=graduated, graduated_revision=graduated_revision)
        self.on_event("tournament_done", {"claim_id": claim.claim_id,
                                          "graduated": graduated,
                                          "graduated_revision": graduated_revision,
                                          "breaking_variants": result.breaking_variants})
        return TournamentReport(result=result, blue_problems=blue_problems,
                                patched_trees=patched_trees)
