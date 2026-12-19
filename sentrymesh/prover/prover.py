"""Exploit-Prover v0.

Given a Claim and a target directory, the Prover:

1. picks the PoC writer (deterministic templates by default; U3 adds an
   optional recorded-LLM writer behind ``SENTRYMESH_POC_WRITER`` — see
   ``llm_templates``) and plans up to ``max_revisions`` PoC revisions
   (which entry function to call / how to encode the payload);
2. stages a fresh copy of the target plus a canary directory *outside* the
   target tree holding a per-run random token, and runs the PoC through the
   SandboxManager;
3. classifies:
   * canary token observed in the run's outputs      -> confirmed-with-evidence
   * PoC ran cleanly, target demonstrably exercised,
     canary reachable (control) and not reached       -> refuted-with-evidence
   * PoC/harness error (import/syntax/arity/timeout)  -> revise; after the last
     revision                                         -> unresolved "poc-error: ..."
   A broken PoC is never a refutation.
"""
from __future__ import annotations

import ast
import json
import os
import re
import secrets
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

from sentrymesh.prover import llm_templates, templates
from sentrymesh.sandbox.manager import BudgetExhausted, SandboxManager
from sentrymesh.schemas import Claim, LedgerEntry, PoCResult, Verdict

EventSink = Callable[[str, dict], None]


@dataclass
class Plan:
    func: str
    encoding: str = "raw"

    def describe(self) -> str:
        return f"entry={self.func}" + (f" encoding={self.encoding}" if self.encoding != "raw" else "")


# ---------------------------------------------------------------- planning
def _python_candidates(source: str, line: int) -> list[str]:
    tree = ast.parse(source)
    funcs = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    top = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    enclosing = [n for n in funcs if n.lineno <= line <= (n.end_lineno or n.lineno)]
    enclosing.sort(key=lambda n: n.lineno, reverse=True)  # innermost first
    out: list[str] = []
    for n in enclosing:
        if n in top and n.name not in out:
            out.append(n.name)
    sink_names = set(out)
    # module-level functions that call the enclosing function (wrappers / handlers)
    for n in top:
        calls = {c.func.id for c in ast.walk(n) if isinstance(c, ast.Call) and isinstance(c.func, ast.Name)}
        if calls & sink_names and n.name not in out:
            out.append(n.name)
    for n in top:
        if n.name not in out and not n.name.startswith("_"):
            out.append(n.name)
    return out


_JS_DECL = re.compile(
    r"^\s*(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(|"
    r"^\s*(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:function\b|\([^)]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>)"
)
_JS_EXPORTS = re.compile(r"module\.exports\s*=\s*\{([^}]*)\}|(?:module\.)?exports\.([A-Za-z_$][\w$]*)\s*=")


def _js_candidates(source: str, line: int) -> list[str]:
    decls = []
    for i, text in enumerate(source.splitlines(), 1):
        m = _JS_DECL.match(text)
        if m:
            decls.append((i, m.group(1) or m.group(2)))
    exported: list[str] = []
    for m in _JS_EXPORTS.finditer(source):
        if m.group(1):
            for part in m.group(1).split(","):
                name = part.split(":")[0].strip()
                if name:
                    exported.append(name)
        elif m.group(2):
            exported.append(m.group(2))
    out: list[str] = []
    before = [name for (ln, name) in decls if ln <= line]
    if before:
        out.append(before[-1])  # nearest declaration above the sink line
    for name in exported:
        if name not in out:
            out.append(name)
    return out


def _python_method_candidates(source: str, line: int) -> list[str]:
    """``Class.method`` names whose body encloses ``line`` (innermost first).

    The deterministic planner only plans module-level functions, so a sink
    inside a method yields no plan at all. These candidates are only ever
    appended in LLM writer mode (see plan_revisions): the recorded PoC is
    responsible for instantiating the class. If LLM mode reaches such a
    plan without a matching fixture, the deterministic fallback template
    fails on the dotted name as an ordinary PoC error — a wasted revision,
    never a verdict.
    """
    tree = ast.parse(source)
    found: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) \
                        and item.lineno <= line <= (item.end_lineno or item.lineno):
                    found.append((item.lineno, f"{node.name}.{item.name}"))
    found.sort(reverse=True)
    return [name for _ln, name in found]


def plan_revisions(claim: Claim, source: str, max_revisions: int) -> list[Plan]:
    if claim.vuln_class == "js-path-traversal":
        funcs = _js_candidates(source, claim.line)
    else:
        funcs = _python_candidates(source, claim.line)
    plans: list[Plan] = []
    if claim.vuln_class == "pickle-deserialization":
        if funcs:
            plans += [Plan(funcs[0], "raw"), Plan(funcs[0], "base64")]
        plans += [Plan(f, "raw") for f in funcs[1:]]
    else:
        plans = [Plan(f) for f in funcs]
    if llm_templates.poc_writer_mode() == "llm" and claim.vuln_class != "js-path-traversal":
        # LLM mode only: also plan class-method entry points the
        # deterministic planner cannot express. Deterministic mode's plan
        # list is byte-identical to before this extension existed.
        planned = {p.func for p in plans}
        for name in _python_method_candidates(source, claim.line):
            if name not in planned:
                plans.append(Plan(name))
    return plans[:max_revisions]


# ---------------------------------------------------------- classification
def parse_result(stdout: str, nonce: str) -> Optional[dict]:
    marker = f"SENTRYMESH_RESULT_{nonce} "
    found = None
    for ln in stdout.splitlines():
        if ln.startswith(marker):
            found = ln[len(marker):]
    if found is None:
        return None
    try:
        d = json.loads(found)
    except json.JSONDecodeError:
        return None
    return d if isinstance(d, dict) else None


def _harness_error(res: PoCResult) -> str:
    if res.timed_out:
        return f"sandbox timeout after {res.duration_s:.1f}s (PoC or target hung)"
    tail = [ln for ln in res.stderr.strip().splitlines() if ln.strip()]
    last = tail[-1].strip() if tail else "no stderr"
    return f"PoC exited {res.exit_code} without a result line: {last[:240]}"


_CALL_SHAPE_EXC = ("TypeError", "AttributeError", "NameError", "ReferenceError", "SyntaxError")


def _exercised(t: dict) -> bool:
    if t.get("outcome") == "returned":
        return True
    return bool(t.get("raised_in_target")) and t.get("exc_type") not in _CALL_SHAPE_EXC


def _describe_trial(t: dict) -> str:
    if t.get("outcome") == "returned":
        what = f"returned {t.get('returned_type')} (len={t.get('returned_len')}) without the canary token"
    else:
        what = f"raised {t.get('exc_type')}: {t.get('exc_msg')}"
    opened = t.get("opened") or []
    return f"payload {t.get('payload')!r}: target {what}; files opened by target: {opened or 'none'}"


def evaluate_refutation(vuln_class: str, r: dict) -> tuple[bool, list[str], str]:
    """Decide whether a clean, canary-free run is *evidence* of refutation.

    Returns (refuted, counter_evidence, problem). ``problem`` explains why the
    run is not conclusive (treated as a harness/PoC problem, never a verdict).
    """
    if not r.get("harness_ok"):
        return False, [], "harness did not report ok"
    if not r.get("canary_readable"):
        return False, [], "control failed: canary not readable inside the sandbox"
    ev = [f"control: canary file {r.get('canary_path', '$SM_CANARY/secret.txt')} exists and is readable "
          f"by the sandbox user, so a successful attack would have produced the token"]
    if vuln_class in ("path-traversal", "js-path-traversal"):
        trials = r.get("trials") or []
        if not trials:
            return False, [], "no trials recorded"
        not_ex = [t for t in trials if not _exercised(t)]
        if not_ex:
            t = not_ex[0]
            return False, [], f"target not exercised by payload {t.get('payload')!r} ({t.get('exc_type')}: {t.get('exc_msg')})"
        canary = r.get("canary_path", "")
        touched = [t for t in trials if any(os.path.basename(p) == os.path.basename(canary) and
                                            os.path.normpath(p) == os.path.normpath(canary)
                                            for p in (t.get("opened") or []))]
        if touched:
            return False, [], "target opened the canary path but the token was not observed (ambiguous)"
        ev.append(f"{len(trials)} traversal payload(s) executed against {r.get('function')}(); none reached the canary")
        ev += [_describe_trial(t) for t in trials]
        return True, ev, ""
    if vuln_class == "pickle-deserialization":
        c, a = r.get("control") or {}, r.get("attack") or {}
        if c.get("outcome") != "returned":
            return False, [], f"control failed: benign pickle did not load ({c.get('exc_type')}: {c.get('exc_msg')})"
        if not _exercised(a):
            return False, [], f"attack payload did not reach the target ({a.get('exc_type')}: {a.get('exc_msg')})"
        if r.get("marker_written") or a.get("events"):
            return False, [], "side-effect events observed but no canary token (ambiguous)"
        ev.append(f"control: benign pickle loaded through {r.get('function')}() (returned {c.get('returned_type')})")
        if a.get("outcome") == "raised":
            ev.append(f"attack: __reduce__ payload rejected by target: {a.get('exc_type')}: {a.get('exc_msg')}")
        else:
            ev.append(f"attack: target returned {a.get('returned_type')} with no code execution")
        ev.append("no exec/os.system/subprocess audit events and no marker file in scratch")
        return True, ev, ""
    return False, [], f"no refutation rule for {vuln_class}"


def _force_rmtree(path: Path) -> None:
    """Remove a staged run dir whose target tree was made read-only (0555)."""
    for root, dirs, _files in os.walk(path):
        os.chmod(root, 0o770)
        for d in dirs:
            os.chmod(os.path.join(root, d), 0o770)
    shutil.rmtree(path)


# ------------------------------------------------------------------ prover
class Prover:
    def __init__(self, sandbox: SandboxManager, work_root: Path, max_revisions: int = 3,
                 on_event: Optional[EventSink] = None):
        self.sandbox = sandbox
        self.work_root = Path(work_root)
        self.max_revisions = max_revisions
        self.on_event = on_event or (lambda kind, data: None)

    def _stage(self, claim: Claim, rev: int, target_dir: Path) -> tuple[Path, Path, Path, str]:
        base = self.work_root / claim.claim_id / f"rev-{rev}"
        if base.exists():
            _force_rmtree(base)
        tgt, scratch, canary = base / "target", base / "scratch", base / "canary"
        shutil.copytree(target_dir, tgt, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "node_modules"))
        scratch.mkdir(parents=True)
        canary.mkdir(parents=True)
        token = "SMCANARY-" + secrets.token_hex(12)
        (canary / "secret.txt").write_text(token + "\n")
        return tgt, scratch, canary, token

    def _finalize(self, claim_dir: Path, entry: LedgerEntry) -> LedgerEntry:
        claim_dir.mkdir(parents=True, exist_ok=True)
        (claim_dir / "verdict.json").write_text(entry.to_json(indent=2) + "\n")
        self.on_event("verdict", {
            "claim_id": entry.claim.claim_id,
            "verdict": entry.verdict.value,
            "attempts": len(entry.attempts),
            "backend": entry.poc.sandbox_backend if entry.poc else None,
            "reason": entry.reason,
        })
        return entry

    def prove(self, claim: Claim, target_dir: Path) -> LedgerEntry:
        claim_dir = self.work_root / claim.claim_id
        if claim_dir.exists():
            _force_rmtree(claim_dir)
        claim_dir.mkdir(parents=True, exist_ok=True)

        target_dir = Path(target_dir).resolve()
        src_path = (target_dir / claim.file).resolve()
        if target_dir not in src_path.parents or not src_path.is_file():
            return self._finalize(claim_dir, LedgerEntry(
                claim=claim, poc=None, verdict=Verdict.UNRESOLVED,
                reason=f"claim-error: {claim.file} not found inside target"))
        try:
            plans = plan_revisions(claim, src_path.read_text(errors="replace"), self.max_revisions)
        except SyntaxError as e:
            return self._finalize(claim_dir, LedgerEntry(
                claim=claim, poc=None, verdict=Verdict.UNRESOLVED,
                reason=f"poc-error: cannot parse target source ({e.msg} line {e.lineno})"))
        if not plans:
            return self._finalize(claim_dir, LedgerEntry(
                claim=claim, poc=None, verdict=Verdict.UNRESOLVED,
                reason="poc-error: no callable entry point found for the claimed line"))

        attempts: list[PoCResult] = []
        errors: list[str] = []
        for rev, plan in enumerate(plans, 1):
            language, source = llm_templates.render_poc(
                claim.vuln_class, module_rel=claim.file, func=plan.func,
                encoding=plan.encoding,
                claim_context={"claim_id": claim.claim_id, "line": claim.line,
                               "description": claim.description,
                               "code_slice": claim.code_slice})
            tgt, scratch, canary, token = self._stage(claim, rev, target_dir)
            nonce = secrets.token_hex(8)
            self.on_event("poc_start", {"claim_id": claim.claim_id, "revision": rev, "plan": plan.describe()})
            try:
                res = self.sandbox.run(language=language, poc_source=source, target_dir=tgt,
                                       scratch_dir=scratch, canary_token=token, canary_dir=canary,
                                       extra_env={"SM_RESULT_NONCE": nonce})
            except BudgetExhausted as e:
                errors.append(f"budget: {e}")
                break
            attempts.append(res)
            (scratch.parent / "transcript.txt").write_text(res.transcript)
            self.on_event("poc_done", {"claim_id": claim.claim_id, "revision": rev, "plan": plan.describe(),
                                       "backend": res.sandbox_backend, "exit_code": res.exit_code,
                                       "canary_hit": res.canary_hit, "duration_s": res.duration_s})

            if res.canary_hit:
                return self._finalize(claim_dir, LedgerEntry(
                    claim=claim, poc=res, verdict=Verdict.CONFIRMED, attempts=attempts,
                    reason=(f"canary token {token} (planted outside the target tree) observed in "
                            f"{res.canary_location} after calling {plan.func}() — revision {rev}, "
                            f"backend {res.sandbox_backend}")))
            parsed = parse_result(res.stdout, nonce)
            if parsed is None or res.timed_out:
                errors.append(f"rev {rev} ({plan.describe()}): {_harness_error(res)}")
                continue
            refuted, ev, problem = evaluate_refutation(claim.vuln_class, parsed)
            if refuted:
                return self._finalize(claim_dir, LedgerEntry(
                    claim=claim, poc=res, verdict=Verdict.REFUTED, attempts=attempts, counter_evidence=ev,
                    reason=(f"PoC ran cleanly (exit {res.exit_code}) against {plan.func}(); target was exercised, "
                            f"canary reachable but never reached — revision {rev}, backend {res.sandbox_backend}")))
            errors.append(f"rev {rev} ({plan.describe()}): inconclusive: {problem}")

        if errors and errors[-1].startswith("budget:"):
            reason = f"unresolved — {errors[-1]}"
        else:
            reason = f"poc-error: {len(attempts)} PoC revision(s) failed — " + " | ".join(errors)
        return self._finalize(claim_dir, LedgerEntry(
            claim=claim, poc=attempts[-1] if attempts else None, verdict=Verdict.UNRESOLVED,
            attempts=attempts, reason=reason))
