"""Blue — the Patch agent (Day 4: deterministic patch templates).

Same honest status as the Prover's Day-1 templates: no LLM is wired in
this environment, so Blue is a set of per-class source-to-source patch
strategies behind the patch-agent interface. Each strategy either
produces a concrete patched file (plus a unified diff and a written
rationale) or reports *why it cannot patch this shape* — a patch that
was never written is recorded as such, never invented.

Strategies are revisioned the way a human patch series is:

* revision 1 is the natural first fix for the class;
* revision 2 is the strengthened fix, written against the *original*
  source when a Red variant breaks revision 1 (patch-on-patch diffs
  are impossible to review, so Blue always diffs against the original).

Python path traversal
    rev 1 ``realpath-containment`` — route the claimed ``os.path.join``
    through a helper that realpaths base and target and requires
    ``commonpath`` containment. realpath also resolves symlinks, so a
    symlinked component inside the root cannot smuggle the read out.
    rev 2 ``realpath-containment+absolute-deny`` — additionally rejects
    absolute ``name`` arguments outright before joining.

Python pickle deserialization
    rev 1 ``restricted-unpickler`` — replace ``pickle.loads`` in the
    claimed function with a loader whose ``find_class`` refuses *every*
    global. Data-only pickles (dict/list/str/numbers) never call
    ``find_class`` and keep loading; any ``__reduce__`` payload dies.
    rev 2 ``restricted-unpickler+bytes-only`` — additionally requires a
    bytes-like input, so a text/base64 side channel cannot reach the
    unpickler at all.

JS path traversal
    rev 1 ``resolve-containment`` — after the claimed ``path.join``,
    ``path.resolve`` the result and require prefix containment, then
    read the resolved path. This is the classic almost-right fix (the
    shape of the fixtures' own "safe" sibling function): it stops
    ``..`` escapes but *not* a symlinked component, because
    ``path.resolve`` does not resolve symlinks.
    rev 2 ``realpath-containment`` — same shape with
    ``fs.realpathSync`` on both the candidate and the root, so symlink
    components resolve to their true location before the check.
"""
from __future__ import annotations

import ast
import difflib
import re
from dataclasses import dataclass

from sentrymesh.schemas import Claim


@dataclass
class PatchOutcome:
    ok: bool
    strategy: str = ""
    patched_source: str = ""
    diff: str = ""
    rationale: str = ""
    problem: str = ""


def _diff(rel_file: str, original: str, patched: str) -> str:
    return "".join(difflib.unified_diff(
        original.splitlines(keepends=True), patched.splitlines(keepends=True),
        fromfile=f"a/{rel_file}", tofile=f"b/{rel_file}"))


def _fail(strategy: str, problem: str) -> PatchOutcome:
    return PatchOutcome(ok=False, strategy=strategy, problem=problem)


def _matching_paren(text: str, open_idx: int) -> int:
    """Index of the paren closing the one at ``open_idx`` (-1 if none)."""
    depth = 0
    for i in range(open_idx, len(text)):
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return i
    return -1


def _split_top_level(args: str) -> list[str]:
    parts, depth, cur = [], 0, ""
    for ch in args:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    if cur.strip():
        parts.append(cur)
    return [p.strip() for p in parts]


def _insert_after_imports(lines: list[str], block: list[str]) -> list[str]:
    """Insert ``block`` after the last top-of-file import line."""
    last = -1
    for i, ln in enumerate(lines[:60]):
        if re.match(r"^(import\s|from\s+\S+\s+import\s)", ln):
            last = i
        elif ln.strip() and not ln.startswith(("#", '"""', "'''")) and last >= 0:
            break
    at = last + 1 if last >= 0 else 0
    return lines[:at] + [""] + block + lines[at:]


# --------------------------------------------------------------------- python
_PY_CONTAIN_HELPER = [
    "def _sm_contained_join(base, name):",
    '    """SentryMesh patch: resolve base+name and require containment."""',
    "    _base = os.path.realpath(base)",
    "    _target = os.path.realpath(os.path.join(_base, name))",
    "    if os.path.commonpath([_target, _base]) != _base:",
    '        raise ValueError("requested name escapes the storage root")',
    "    return _target",
]

_PY_CONTAIN_HELPER_V2 = [
    "def _sm_contained_join(base, name):",
    '    """SentryMesh patch: deny absolute names; resolve and contain."""',
    "    if os.path.isabs(name):",
    '        raise ValueError("absolute paths are not allowed")',
    "    _base = os.path.realpath(base)",
    "    _target = os.path.realpath(os.path.join(_base, name))",
    "    if os.path.commonpath([_target, _base]) != _base:",
    '        raise ValueError("requested name escapes the storage root")',
    "    return _target",
]


def _py_enclosing_func(source: str, line: int):
    tree = ast.parse(source)
    funcs = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    enclosing = [n for n in funcs if n.lineno <= line <= (n.end_lineno or n.lineno)]
    if not enclosing:
        return None
    return max(enclosing, key=lambda n: n.lineno)


def _patch_py_traversal(source: str, claim: Claim, revision: int) -> PatchOutcome:
    strategy = "realpath-containment" if revision == 1 else "realpath-containment+absolute-deny"
    fn = _py_enclosing_func(source, claim.line)
    if fn is None:
        return _fail(strategy, f"no enclosing top-level function for {claim.file}:{claim.line}")
    lines = source.splitlines()
    seg = lines[fn.lineno - 1:fn.end_lineno]
    # Locate os.path.join(...) occurrences in the function; prefer the one
    # nearest above the claimed sink line, else the first in the function.
    occurrences = []  # (abs_line_idx, seg_line_idx, start_col, end_col, base, arg)
    for j, text in enumerate(seg):
        at = text.find("os.path.join(")
        while at >= 0:
            open_idx = at + len("os.path.join")
            close = _matching_paren(text, open_idx)
            if close < 0:
                break
            parts = _split_top_level(text[open_idx + 1:close])
            if len(parts) == 2:
                occurrences.append((fn.lineno - 1 + j, j, at, close, parts[0], parts[1]))
            at = text.find("os.path.join(", close)
    if not occurrences:
        return _fail(strategy, "no two-argument os.path.join(...) found in the claimed function")
    sink_idx = claim.line - 1
    above = [o for o in occurrences if o[0] <= sink_idx]
    chosen = above[-1] if above else occurrences[0]
    _abs, j, start, close, base, arg = chosen
    seg[j] = seg[j][:start] + f"_sm_contained_join({base}, {arg})" + seg[j][close + 1:]
    lines[fn.lineno - 1:fn.end_lineno] = seg
    if "_sm_contained_join" not in source:
        helper = _PY_CONTAIN_HELPER if revision == 1 else _PY_CONTAIN_HELPER_V2
        lines = _insert_after_imports(lines, helper)
    patched = "\n".join(lines) + ("\n" if source.endswith("\n") else "")
    rationale = (
        f"The claimed path construction in {fn.name}() flowed straight into a file open. "
        f"Revision {revision} routes it through _sm_contained_join(): the base and the "
        "joined path are both resolved with os.path.realpath (so symlinked components "
        "resolve to their true location) and the result must satisfy commonpath "
        "containment under the base, or ValueError is raised before any open."
        + (" Absolute names are rejected outright as a second layer." if revision == 2 else ""))
    return PatchOutcome(ok=True, strategy=strategy, patched_source=patched,
                        diff=_diff(claim.file, source, patched), rationale=rationale)


_PY_PICKLE_HELPER = [
    "class _SMRestrictedUnpickler(pickle.Unpickler):",
    '    """SentryMesh patch: refuse every global while unpickling.',
    "",
    "    Data-only pickles (dicts, lists, strings, numbers) never call",
    "    find_class; any __reduce__/GLOBAL reference is rejected, so no",
    "    payload-supplied code can execute during a restore.",
    '    """',
    "",
    "    def find_class(self, module, name):",
    "        raise pickle.UnpicklingError(",
    '            "SentryMesh: global %s.%s is forbidden in restored data" % (module, name))',
    "",
    "",
    "def _sm_safe_loads(data):",
    "    import io",
    "",
    "    return _SMRestrictedUnpickler(io.BytesIO(data)).load()",
]

_PY_PICKLE_HELPER_V2 = [
    "class _SMRestrictedUnpickler(pickle.Unpickler):",
    '    """SentryMesh patch: refuse every global while unpickling."""',
    "",
    "    def find_class(self, module, name):",
    "        raise pickle.UnpicklingError(",
    '            "SentryMesh: global %s.%s is forbidden in restored data" % (module, name))',
    "",
    "",
    "def _sm_safe_loads(data):",
    "    import io",
    "",
    "    if not isinstance(data, (bytes, bytearray)):",
    '        raise TypeError("SentryMesh: restored data must be bytes")',
    "    return _SMRestrictedUnpickler(io.BytesIO(bytes(data))).load()",
]


def _patch_py_pickle(source: str, claim: Claim, revision: int) -> PatchOutcome:
    strategy = "restricted-unpickler" if revision == 1 else "restricted-unpickler+bytes-only"
    fn = _py_enclosing_func(source, claim.line)
    if fn is None:
        return _fail(strategy, f"no enclosing top-level function for {claim.file}:{claim.line}")
    lines = source.splitlines()
    seg = lines[fn.lineno - 1:fn.end_lineno]
    hit = None
    for j, text in enumerate(seg):
        if "pickle.loads(" in text:
            hit = j
            break
    if hit is None:
        return _fail(strategy, "no pickle.loads(...) call found in the claimed function")
    seg[hit] = seg[hit].replace("pickle.loads(", "_sm_safe_loads(", 1)
    lines[fn.lineno - 1:fn.end_lineno] = seg
    if "_sm_safe_loads" not in source:
        helper = _PY_PICKLE_HELPER if revision == 1 else _PY_PICKLE_HELPER_V2
        lines = _insert_after_imports(lines, helper)
    patched = "\n".join(lines) + ("\n" if source.endswith("\n") else "")
    rationale = (
        f"{fn.name}() unpickled caller-supplied bytes with pickle.loads, which executes "
        "whatever __reduce__ a payload carries. Revision "
        f"{revision} swaps the call for _sm_safe_loads(): a restricted unpickler whose "
        "find_class refuses every global, so data-only snapshots keep loading while "
        "code-execution payloads raise UnpicklingError."
        + (" Non-bytes input is rejected before the unpickler runs." if revision == 2 else ""))
    return PatchOutcome(ok=True, strategy=strategy, patched_source=patched,
                        diff=_diff(claim.file, source, patched), rationale=rationale)


# ------------------------------------------------------------------------- js
_JS_JOIN_ASSIGN = re.compile(
    r"^(?P<indent>\s*)(?P<decl>const|let|var)\s+(?P<var>[A-Za-z_$][\w$]*)\s*=\s*path\.join\(")


def _patch_js_traversal(source: str, claim: Claim, revision: int) -> PatchOutcome:
    strategy = "resolve-containment" if revision == 1 else "realpath-containment"
    lines = source.splitlines()
    # Find path.join assignments; prefer the one nearest above/at the claim line.
    found = []  # (line_idx, indent, var, base, arg)
    for i, text in enumerate(lines):
        m = _JS_JOIN_ASSIGN.match(text)
        if not m:
            continue
        open_idx = text.find("(", m.start())
        close = _matching_paren(text, open_idx)
        if close < 0:
            continue
        parts = _split_top_level(text[open_idx + 1:close])
        if len(parts) == 2:
            found.append((i, m.group("indent"), m.group("var"), parts[0], parts[1]))
    if not found:
        return _fail(strategy, "no `const x = path.join(base, arg)` assignment found")
    at_or_above = [f for f in found if f[0] <= claim.line - 1]
    i, indent, var, base, arg = at_or_above[-1] if at_or_above else found[0]
    resolver = "path.resolve" if revision == 1 else "fs.realpathSync"
    check = [
        f"{indent}const _smResolved = {resolver}({var});",
        f"{indent}if (!_smResolved.startsWith({resolver}({base}) + path.sep)) "
        "{ throw new Error('requested name escapes the storage root'); }",
    ]
    lines[i + 1:i + 1] = check
    # Rewrite the first read of `var` after the assignment (same function:
    # stop at a closing brace in column 0 or the next function declaration).
    read_re = re.compile(r"(fs\.(?:readFileSync|createReadStream|readFile)\(\s*)" + re.escape(var) + r"\b")
    rewrote = False
    for j in range(i + 1 + len(check), len(lines)):
        text = lines[j]
        if re.match(r"^(function|})", text) and j > i + 1 + len(check):
            break
        new, n = read_re.subn(r"\1_smResolved", text, count=1)
        if n:
            lines[j] = new
            rewrote = True
            break
    if not rewrote:
        return _fail(strategy, f"no fs read of {var} found after the join to rewrite")
    patched = "\n".join(lines) + ("\n" if source.endswith("\n") else "")
    if revision == 1:
        rationale = (
            "The claimed serve path joined the storage root with a caller-supplied "
            "name and read it unchecked. Revision 1 resolves the joined path and "
            "requires prefix containment under the resolved root before the read, "
            "which now uses the resolved path. (Known limit, recorded honestly: "
            "path.resolve does not resolve symlinks — Red's job is to test exactly "
            "that.)")
    else:
        rationale = (
            "Revision 2 replaces path.resolve with fs.realpathSync on both the "
            "candidate path and the root, so a symlinked component inside the "
            "storage tree resolves to its true location before the containment "
            "check — the symlink escape that defeats resolve-only checks is closed.")
    return PatchOutcome(ok=True, strategy=strategy, patched_source=patched,
                        diff=_diff(claim.file, source, patched), rationale=rationale)


# --------------------------------------------------------------------- facade
def make_patch(claim: Claim, source: str, revision: int) -> PatchOutcome:
    """Blue's interface: patch ``source`` (the claimed file's text) for ``claim``.

    ``revision`` is 1 for the first patch, 2 for the strengthened patch
    written after a Red break. Always diffs against the original source.
    """
    if revision not in (1, 2):
        return _fail("", f"unsupported patch revision {revision}")
    try:
        if claim.vuln_class == "path-traversal":
            return _patch_py_traversal(source, claim, revision)
        if claim.vuln_class == "pickle-deserialization":
            return _patch_py_pickle(source, claim, revision)
        if claim.vuln_class == "js-path-traversal":
            return _patch_js_traversal(source, claim, revision)
    except (SyntaxError, ValueError) as e:
        return _fail("", f"patch generation failed on target source: {e}")
    return _fail("", f"no Blue strategy for vuln class {claim.vuln_class!r}")
