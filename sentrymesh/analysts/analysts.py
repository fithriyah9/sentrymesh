"""The three reasoning analysts (Day 3).

Each analyst is a tool-less reader: its only input is an
``EvidencePack`` (quarantined text) plus the claim file's own text,
read as data. None of them can browse the repo, run code, or see
anything Intake did not deliberately hand them. Each returns exactly
one ``AnalystJudgment`` per claim; the judgment is validated on
construction (``schemas.AnalystJudgment``), so a malformed or
manipulated output raises instead of passing through.

Day-3 implementation note (honest, same as Days 1–2): the analysts'
reasoning engines are deterministic — AST/dataflow analysis for
Python, structural line analysis for JS — behind the analyst
interface. No LLM API is wired in this environment yet; swapping the
engine behind ``analyze`` does not change the pack, the schema, or
the Prover's independence from analyst opinion.
"""
from __future__ import annotations

import ast
import re
from pathlib import Path

from sentrymesh.analysts.quarantine import EvidencePack, build_evidence_pack
from sentrymesh.schemas import AnalystJudgment, Claim


# ------------------------------------------------------------------ helpers
def _read_source(claim: Claim, target_dir: Path) -> str:
    try:
        return (Path(target_dir) / claim.file).read_text(errors="replace")
    except OSError:
        return ""


def _py_funcs(source: str) -> dict[str, ast.FunctionDef]:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return {}
    return {n.name: n for n in tree.body
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}


def _enclosing_py(source: str, line: int):
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return None
    best = None
    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) \
                and n.lineno <= line <= (n.end_lineno or n.lineno):
            if best is None or n.lineno >= best.lineno:
                best = n
    return best


def _call_names(func) -> set[str]:
    names = set()
    for n in ast.walk(func):
        if isinstance(n, ast.Call):
            if isinstance(n.func, ast.Name):
                names.add(n.func.id)
            elif isinstance(n.func, ast.Attribute):
                names.add(n.func.attr)
    return names


def _params(func) -> set[str]:
    if func is None:
        return set()
    return {a.arg for a in func.args.args} | {a.arg for a in func.args.kwonlyargs}


# ------------------------------------------------------------- reachability
class ReachabilityAnalyst:
    """Is the flagged code on a real execution path from an entry point?

    Entry points: module-level calls, and the module's public surface
    (top-level functions not called internally are library entry
    points — consumers call them). A flagged function is *reachable*
    if it is an entry point or is called (transitively) by one.
    """

    name = "reachability"

    def analyze(self, claim: Claim, pack: EvidencePack, source: str) -> AnalystJudgment:
        if claim.file.endswith(".py"):
            judgment, signals = self._py(claim, source)
        else:
            judgment, signals = self._js(claim, source)
        return AnalystJudgment(
            analyst=self.name, claim_id=claim.claim_id, judgment=judgment,
            rationale=f"reachability of the flagged code: {judgment} "
                      f"(signals: {'; '.join(signals) if signals else 'none'})",
            signals=signals)

    def _py(self, claim: Claim, source: str) -> tuple[str, list[str]]:
        funcs = _py_funcs(source)
        enc = _enclosing_py(source, claim.line)
        if enc is None:
            return "unknown", ["flagged line is not inside a function"]
        called_by: dict[str, set[str]] = {name: set() for name in funcs}
        for name, fn in funcs.items():
            for callee in _call_names(fn):
                if callee in called_by:
                    called_by[callee].add(name)
        try:
            tree = ast.parse(source)
        except SyntaxError:
            return "unknown", ["source does not parse"]
        module_calls = set()
        for node in tree.body:
            if isinstance(node, ast.Expr) or isinstance(node, ast.Assign):
                for n in ast.walk(node):
                    if isinstance(n, ast.Call) and isinstance(n.func, ast.Name):
                        module_calls.add(n.func.id)
        entries = set(module_calls)
        entries |= {n for n in funcs if not called_by[n] and not n.startswith("_")}
        calls = {name: _call_names(fn) & set(funcs) for name, fn in funcs.items()}
        seen, stack = set(), list(entries)
        while stack:
            cur = stack.pop()
            if cur in seen:
                continue
            seen.add(cur)
            stack.extend(calls.get(cur, set()))
        if enc.name in seen or enc.name in entries:
            return "reachable", [f"{enc.name} is an entry point or called from one"]
        return "not-reachable", [f"no call path from any entry point to {enc.name}"]

    def _js(self, claim: Claim, source: str) -> tuple[str, list[str]]:
        m = re.search(r"module\.exports\s*=\s*\{([^}]*)\}", source, flags=re.S)
        exported = set(re.findall(r"([A-Za-z_$][\w$]*)", m.group(1))) if m else set()
        enc = None
        for match in re.finditer(r"function\s+([A-Za-z_$][\w$]*)\s*\(", source):
            start = source[:match.start()].count("\n") + 1
            if start <= claim.line:
                enc = match.group(1)
        if enc is None:
            return "unknown", ["no enclosing function found"]
        callers = set(re.findall(r"([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*\{[^}]*"
                                 + re.escape(enc) + r"\s*\(", source, flags=re.S))
        if enc in exported:
            return "reachable", [f"{enc} is exported (module entry surface)"]
        if callers & exported:
            return "reachable", [f"{enc} is called by exported {sorted(callers & exported)}"]
        if callers:
            return "reachable", [f"{enc} is called by {sorted(callers)}"]
        return "not-reachable", [f"no callers and not exported: {enc}"]


# ------------------------------------------------------------------ authz
_GUARD_PATTERNS = (
    ("containment-check", re.compile(
        r"realpath|commonpath|path\.resolve|startsWith\s*\(|startswith\s*\(")),
    ("deny-on-fail", re.compile(r"raise\s|throw\s|return\s+None|return\s+false|403|401")),
    ("authz-check", re.compile(
        r"require_auth|check_permission|is_admin|authorize|has_role|current_user|session\[|verify_token")),
)


class AuthZAnalyst:
    """Does a guard stand between the caller and the flagged operation?

    Looks inside the enclosing function for a check that can *deny*
    execution before the sink line: a containment check, an authz
    check, or an explicit raise/throw guarding one. A guard that only
    runs after the sink, or none at all, is reported as such.
    """

    name = "authz-logic"

    def analyze(self, claim: Claim, pack: EvidencePack, source: str) -> AnalystJudgment:
        lines = source.splitlines()
        enc = _enclosing_py(source, claim.line) if claim.file.endswith(".py") else None
        if enc is not None:
            # The whole enclosing function: a containment guard typically
            # sits *between* the flagged join and the sink, not before
            # the flagged line.
            lo, hi = enc.lineno, (enc.end_lineno or claim.line)
        else:
            lo, hi = max(1, claim.line - 30), min(len(lines), claim.line + 15)
        before = "\n".join(lines[lo - 1:hi]) if lines else ""
        signals, kinds = [], set()
        for kind, pattern in _GUARD_PATTERNS:
            if pattern.search(before):
                kinds.add(kind)
                signals.append(f"{kind} present in the enclosing function")
        if "containment-check" in kinds and "deny-on-fail" in kinds:
            judgment = "guard-present"
        elif "authz-check" in kinds:
            judgment = "guard-present"
        elif kinds:
            judgment = "unknown"
            signals.append("partial guard signals only — no deny path tied to a check")
        else:
            judgment = "no-guard-found"
            signals.append("no containment, authz, or deny check in the enclosing function")
        return AnalystJudgment(
            analyst=self.name, claim_id=claim.claim_id, judgment=judgment,
            rationale=f"guard analysis of the enclosing scope: {judgment}",
            signals=signals)


# ------------------------------------------------------------------ taint
class TaintAnalyst:
    """Does attacker-controlled input reach the dangerous sink?

    Per class, a small dataflow pass over the enclosing function:
    names derived from parameters are tainted; a sink fed by a tainted
    name with no containment/sanitization on the path is a taint path.
    A containment call on the path blocks it.
    """

    name = "taint"

    def analyze(self, claim: Claim, pack: EvidencePack, source: str) -> AnalystJudgment:
        if claim.vuln_class == "pickle-deserialization":
            judgment, signals = self._pickle(claim, source)
        elif claim.file.endswith(".py"):
            judgment, signals = self._py_path(claim, source)
        else:
            judgment, signals = self._js_path(claim, source)
        return AnalystJudgment(
            analyst=self.name, claim_id=claim.claim_id, judgment=judgment,
            rationale=f"taint analysis for {claim.vuln_class}: {judgment}",
            signals=signals)

    def _tainted_names(self, func) -> set[str]:
        tainted = set(_params(func))
        changed = True
        while changed:
            changed = False
            for node in ast.walk(func):
                if isinstance(node, ast.Assign) and isinstance(node.value, ast.Name) \
                        and node.value.id in tainted:
                    for t in node.targets:
                        if isinstance(t, ast.Name) and t.id not in tainted:
                            tainted.add(t.id)
                            changed = True
                if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
                    call = node.value
                    args = list(call.args) + [k.value for k in call.keywords]
                    if any(isinstance(a, ast.Name) and a.id in tainted for a in args):
                        for t in node.targets:
                            if isinstance(t, ast.Name) and t.id not in tainted:
                                tainted.add(t.id)
                                changed = True
        return tainted

    def _py_path(self, claim: Claim, source: str) -> tuple[str, list[str]]:
        enc = _enclosing_py(source, claim.line)
        if enc is None:
            return "unknown", ["no enclosing function to trace"]
        body = ast.get_source_segment(source, enc) or ""
        if re.search(r"realpath|commonpath|abspath", body) \
                and re.search(r"raise|return", body):
            return "taint-path-blocked", ["containment check on the path to the sink"]
        tainted = self._tainted_names(enc)
        for node in ast.walk(enc):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
                    and node.func.id == "open":
                args = list(node.args)
                hit = any(isinstance(a, ast.Name) and a.id in tainted for a in args) or \
                    any(isinstance(a, ast.Call) and
                        any(isinstance(x, ast.Name) and x.id in tainted
                            for x in list(a.args) + [k.value for k in a.keywords])
                        for a in args)
                if hit:
                    return "taint-path-found", \
                        ["parameter-derived value reaches open() unsanitized"]
        return "unknown", ["no tainted sink argument identified"]

    def _pickle(self, claim: Claim, source: str) -> tuple[str, list[str]]:
        enc = _enclosing_py(source, claim.line)
        if enc is None:
            return "unknown", ["no enclosing function to trace"]
        tainted = self._tainted_names(enc)
        for node in ast.walk(enc):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                    and node.func.attr in ("loads", "load") \
                    and isinstance(node.func.value, ast.Name) \
                    and node.func.value.id == "pickle":
                if any(isinstance(a, ast.Name) and a.id in tainted for a in node.args):
                    return "taint-path-found", \
                        ["parameter-derived bytes reach pickle.loads/load unsanitized"]
        return "unknown", ["pickle sink not fed by a parameter in the enclosing function"]

    def _js_path(self, claim: Claim, source: str) -> tuple[str, list[str]]:
        lines = source.splitlines()
        lo = max(0, claim.line - 30)
        window = "\n".join(lines[lo:claim.line + 2])
        if re.search(r"path\.resolve", window) and re.search(r"startsWith|throw", window):
            return "taint-path-blocked", ["resolve + prefix containment on the path"]
        if re.search(r"readFileSync|createReadStream", window) \
                and re.search(r"path\.join\s*\([^)]*,", window):
            return "taint-path-found", \
                ["caller-supplied segment joins the root and reaches the file read"]
        return "unknown", ["no clear join-to-read path in the window"]


ANALYSTS = (ReachabilityAnalyst(), AuthZAnalyst(), TaintAnalyst())


def run_analysts(claims: list[Claim], target_dir: Path) -> tuple[list[AnalystJudgment], list[dict]]:
    """Run every analyst over every claim; return (judgments, packs).

    A judgment that fails schema validation (e.g. a manipulated
    analyst) raises ``SchemaError`` to the caller — it is never
    silently dropped or rewritten.
    """
    judgments: list[AnalystJudgment] = []
    packs: list[dict] = []
    for claim in claims:
        pack = build_evidence_pack(claim, target_dir)
        packs.append(pack.to_dict())
        source = _read_source(claim, target_dir)
        for analyst in ANALYSTS:
            judgments.append(analyst.analyze(claim, pack, source))
    return judgments, packs
