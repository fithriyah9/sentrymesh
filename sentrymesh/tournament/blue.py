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

Python dynamic path construction (Day 8: f-strings, ``%``-formatting,
``str.format``, plain concatenation, pathlib ``/``)
    rev 1 ``dynamic-containment`` — the claimed sink (``open(...)`` or
    a pathlib read) receives a path *expression*, not a join; wrap the
    expression in ``_sm_contained_path(base, expr)`` where ``base`` is
    the storage-root expression the construction starts from. The
    helper realpaths the fully built path (symlinks resolve to their
    true location) and requires commonpath containment, returning the
    resolved path in the base's own type (``str`` stays ``str``, a
    ``pathlib`` base yields a ``Path``) so the sink behaves as before.
    When the sink argument is a local variable, the wrap is applied to
    the assignment that builds it.
    rev 2 ``dynamic-containment+absolute-deny`` — additionally rejects
    an absolute caller-supplied name argument before the sink runs.

Python pickle deserialization
    rev 1 ``restricted-unpickler`` — replace ``pickle.loads`` in the
    claimed function with a loader whose ``find_class`` refuses *every*
    global. Data-only pickles (dict/list/str/numbers) never call
    ``find_class`` and keep loading; any ``__reduce__`` payload dies.
    rev 2 ``restricted-unpickler+bytes-only`` — additionally requires a
    bytes-like input, so a text/base64 side channel cannot reach the
    unpickler at all.
    The same restricted class covers the two sibling sink shapes:
    ``pickle.load(stream)`` (rev 1 ``restricted-unpickler-load`` swaps
    the call for ``_sm_safe_load(stream)``; rev 2
    ``restricted-unpickler-load+bytes-only`` first reads the stream
    out and requires bytes before loading) and the class API
    ``pickle.Unpickler(...).load()`` (rev 1
    ``restricted-unpickler-class`` swaps the class for the restricted
    subclass, call shape unchanged; rev 2
    ``restricted-unpickler-class+bytes-only`` collapses a
    ``BytesIO``-fed Unpickler call to the bytes-only
    ``_sm_safe_loads``).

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

JS dynamic path construction (Day 8: template literals, string
concatenation, ``path.resolve``)
    rev 1 ``dynamic-realpath-containment`` — the read (or the
    ``path.resolve`` assignment feeding it) receives a built
    expression; wrap it in ``_smContained(root, expr)``, which
    realpaths both sides (symlinks resolved) and requires prefix
    containment before the read. Unlike the Day-4 ``path.join``
    revision 1, this strategy starts from realpath — the resolve-only
    weakness is already priced in.
    rev 2 ``dynamic-realpath-containment+absolute-deny`` — additionally
    rejects an absolute caller-supplied name before the read.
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
        return _patch_py_dynamic(source, claim, revision)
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


# ------------------------------------------------- python dynamic construction
_PY_CONTAIN_DYNAMIC_HELPER = [
    "def _sm_contained_path(base, target):",
    '    """SentryMesh patch: resolve a dynamically built path; require containment."""',
    "    _base = os.path.realpath(base)",
    "    _target = os.path.realpath(target)",
    "    if os.path.commonpath([_target, _base]) != _base:",
    '        raise ValueError("requested name escapes the storage root")',
    "    if isinstance(base, str):",
    "        return _target",
    "    return type(base)(_target)",
]


def _span_offsets(source: str):
    """Absolute offset of the start of each 1-based line."""
    starts = [0]
    for ln in source.splitlines(keepends=True):
        starts.append(starts[-1] + len(ln))
    return starts


def _apply_edits(source: str, edits: list) -> str:
    """Apply (sl, sc, el, ec, replacement) splices, last-first."""
    starts = _span_offsets(source)
    out = source
    keyed = sorted(edits, key=lambda e: starts[e[0] - 1] + e[1], reverse=True)
    for sl, sc, el, ec, rep in keyed:
        out = out[:starts[sl - 1] + sc] + rep + out[starts[el - 1] + ec:]
    return out


def _py_sink_at_line(fn, line: int):
    """The sink call at ``line`` inside ``fn``: (kind, expr_node, call_node).

    kind "call"   — ``open(expr, ...)`` / ``io.open(expr, ...)``;
                    expr is the first argument.
    kind "method" — ``(expr).read_text()/read_bytes()/open()`` (pathlib);
                    expr is the object the method is called on.
    Falls back to the sink nearest the claimed line: a nomination may
    legitimately land on the construction line one above the sink.
    """
    best = None
    nearest = None
    for node in ast.walk(fn):
        if not isinstance(node, ast.Call):
            continue
        f = node.func
        found = None
        if isinstance(f, ast.Name) and f.id == "open" and node.args:
            found = ("call", node.args[0])
        elif isinstance(f, ast.Attribute) and f.attr == "open" \
                and isinstance(f.value, ast.Name) and f.value.id == "io" and node.args:
            found = ("call", node.args[0])
        elif isinstance(f, ast.Attribute) and f.attr in (
                "read_text", "read_bytes", "write_text", "write_bytes", "open"):
            found = ("method", f.value)
        if not found:
            continue
        dist = abs(node.lineno - line)
        if nearest is None or (dist, node.lineno) < (nearest[0], nearest[1].lineno):
            nearest = (dist, node, found)
        if node.lineno <= line <= (node.end_lineno or node.lineno):
            size = ((node.end_lineno or node.lineno) - node.lineno,
                    (node.end_col_offset or 0) - node.col_offset)
            if best is None or size < best[0]:
                best = (size, found[0], found[1], node)
    if best is not None:
        return best[1], best[2], best[3]
    if nearest is not None:
        return nearest[2][0], nearest[2][1], nearest[1]
    return None


def _names_in_order(expr) -> list:
    names = [n for n in ast.walk(expr) if isinstance(n, ast.Name)]
    return sorted(names, key=lambda n: (n.lineno, n.col_offset))


def _patch_py_dynamic(source: str, claim: Claim, revision: int) -> PatchOutcome:
    strategy = "dynamic-containment" if revision == 1 else "dynamic-containment+absolute-deny"
    try:
        return _patch_py_dynamic_inner(source, claim, revision, strategy)
    except Exception as e:  # a Blue failure is recorded, never raised into the gate
        return _fail(strategy, f"dynamic patch generation failed: {e}")


def _patch_py_dynamic_inner(source: str, claim: Claim, revision: int,
                            strategy: str) -> PatchOutcome:
    fn = _py_enclosing_func(source, claim.line)
    if fn is None:
        return _fail(strategy, f"no enclosing top-level function for {claim.file}:{claim.line}")
    params = {a.arg for a in list(fn.args.args) + list(fn.args.kwonlyargs)}
    if fn.args.vararg:
        params.add(fn.args.vararg.arg)
    if fn.args.kwarg:
        params.add(fn.args.kwarg.arg)

    sink = _py_sink_at_line(fn, claim.line)
    if sink is None:
        return _fail(strategy, "no open()/pathlib read sink found at the claimed line "
                               "in the claimed function")
    kind, expr, call_node = sink

    # The statement (direct child of the function body) holding the sink —
    # the revision-2 guard line goes immediately before it.
    sink_stmt = None
    for stmt in fn.body:
        if any(n is call_node for n in ast.walk(stmt)):
            sink_stmt = stmt
            break

    # If the sink argument is a bare local name, the construction lives in
    # its assignment; wrap there instead of at the sink.
    wrap_node = expr
    if kind == "call" and isinstance(expr, ast.Name):
        assign = None
        for stmt in fn.body:
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 \
                    and isinstance(stmt.targets[0], ast.Name) \
                    and stmt.targets[0].id == expr.id \
                    and stmt.lineno < call_node.lineno:
                assign = stmt
        if assign is None:
            return _fail(strategy, f"path variable {expr.id!r} is not assigned inside "
                                   "the claimed function")
        wrap_node = assign.value

    names = _names_in_order(wrap_node)
    base_node = next((n for n in names if n.id not in params), None)
    param_node = next((n for n in names if n.id in params), None)
    if base_node is None:
        return _fail(strategy, "no storage-root expression identified in the claimed "
                               "path construction")
    base_seg = ast.get_source_segment(source, base_node)
    expr_seg = ast.get_source_segment(source, wrap_node)
    if base_seg is None or expr_seg is None:
        return _fail(strategy, "could not extract the claimed path construction")

    edits = [(wrap_node.lineno, wrap_node.col_offset,
              wrap_node.end_lineno or wrap_node.lineno,
              wrap_node.end_col_offset or 0,
              f"_sm_contained_path({base_seg}, {expr_seg})")]
    if revision == 2:
        if param_node is None or sink_stmt is None:
            return _fail(strategy, "no caller-supplied name argument to deny "
                                   "absolutes on")
        indent = " " * sink_stmt.col_offset
        guard = (f"{indent}if os.path.isabs({param_node.id}):\n"
                 f"{indent}    raise ValueError(\"absolute paths are not allowed\")\n")
        edits.append((sink_stmt.lineno, 0, sink_stmt.lineno, 0, guard))

    patched = _apply_edits(source, edits)
    lines = patched.splitlines()
    if "_sm_contained_path" not in source:
        block = []
        if not re.search(r"^import\s+os\b", source, re.M):
            block += ["import os", ""]
        block += _PY_CONTAIN_DYNAMIC_HELPER
        lines = _insert_after_imports(lines, block)
        patched = "\n".join(lines) + ("\n" if source.endswith("\n") else "")
    rationale = (
        f"The claimed path construction in {fn.name}() builds the target path "
        f"dynamically and hands it straight to the sink. Revision {revision} "
        "wraps the construction in _sm_contained_path(): the fully built path "
        "and the storage root are both resolved with os.path.realpath (so "
        "symlinked components resolve to their true location) and the result "
        "must satisfy commonpath containment under the root, or ValueError is "
        "raised before any read. The helper returns the resolved path in the "
        "root's own type, so string and pathlib callers both keep working."
        + (" An absolute caller-supplied name is rejected outright as a "
           "second layer." if revision == 2 else ""))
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


_PY_PICKLE_CLASS_HELPER = [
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
]

_PY_PICKLE_LOAD_HELPER = _PY_PICKLE_CLASS_HELPER + [
    "",
    "",
    "def _sm_safe_load(stream):",
    "    return _SMRestrictedUnpickler(stream).load()",
]

_PY_PICKLE_LOAD_HELPER_V2 = _PY_PICKLE_CLASS_HELPER + [
    "",
    "",
    "def _sm_safe_load(stream):",
    "    import io",
    "",
    "    data = stream.read()",
    "    if not isinstance(data, (bytes, bytearray)):",
    '        raise TypeError("SentryMesh: restored data must be bytes")',
    "    return _SMRestrictedUnpickler(io.BytesIO(bytes(data))).load()",
]

_BYTESIO_UNPICKLER = re.compile(
    r"pickle\.Unpickler\(\s*(?:io\.)?BytesIO\(\s*([A-Za-z_][\w.]*)\s*\)\s*\)\.load\(\s*\)")


def _finish_pickle_patch(claim, fn, lines, seg, source, helper, guard_name,
                         strategy, rationale) -> PatchOutcome:
    lines[fn.lineno - 1:fn.end_lineno] = seg
    if guard_name not in source:
        lines = _insert_after_imports(lines, helper)
    patched = "\n".join(lines) + ("\n" if source.endswith("\n") else "")
    return PatchOutcome(ok=True, strategy=strategy, patched_source=patched,
                        diff=_diff(claim.file, source, patched), rationale=rationale)


def _patch_py_pickle(source: str, claim: Claim, revision: int) -> PatchOutcome:
    fn = _py_enclosing_func(source, claim.line)
    if fn is None:
        strategy = "restricted-unpickler" if revision == 1 else "restricted-unpickler+bytes-only"
        return _fail(strategy, f"no enclosing top-level function for {claim.file}:{claim.line}")
    lines = source.splitlines()
    seg = lines[fn.lineno - 1:fn.end_lineno]

    # Shape 1: pickle.loads(...) — the Day-4 sink shape.
    hit = None
    for j, text in enumerate(seg):
        if "pickle.loads(" in text:
            hit = j
            break
    if hit is not None:
        strategy = "restricted-unpickler" if revision == 1 else "restricted-unpickler+bytes-only"
        seg[hit] = seg[hit].replace("pickle.loads(", "_sm_safe_loads(", 1)
        helper = _PY_PICKLE_HELPER if revision == 1 else _PY_PICKLE_HELPER_V2
        rationale = (
            f"{fn.name}() unpickled caller-supplied bytes with pickle.loads, which executes "
            "whatever __reduce__ a payload carries. Revision "
            f"{revision} swaps the call for _sm_safe_loads(): a restricted unpickler whose "
            "find_class refuses every global, so data-only snapshots keep loading while "
            "code-execution payloads raise UnpicklingError."
            + (" Non-bytes input is rejected before the unpickler runs." if revision == 2 else ""))
        return _finish_pickle_patch(claim, fn, lines, seg, source, helper,
                                    "_sm_safe_loads", strategy, rationale)

    # Shape 2: pickle.load(stream) — the stream-fed sibling (CVE-2018-8021's shape).
    hit = None
    for j, text in enumerate(seg):
        if "pickle.load(" in text:
            hit = j
            break
    if hit is not None:
        strategy = ("restricted-unpickler-load" if revision == 1
                    else "restricted-unpickler-load+bytes-only")
        text = seg[hit]
        at = text.find("pickle.load(")
        open_idx = at + len("pickle.load")
        close = _matching_paren(text, open_idx)
        if close < 0:
            return _fail(strategy, "unbalanced pickle.load(...) call in the claimed function")
        parts = _split_top_level(text[open_idx + 1:close])
        if len(parts) != 1:
            return _fail(strategy, "pickle.load(...) does not take exactly one argument "
                                   "in the claimed function")
        seg[hit] = text[:at] + f"_sm_safe_load({parts[0]})" + text[close + 1:]
        helper = _PY_PICKLE_LOAD_HELPER if revision == 1 else _PY_PICKLE_LOAD_HELPER_V2
        rationale = (
            f"{fn.name}() unpickled a caller-supplied stream with pickle.load, which "
            "executes whatever __reduce__ a payload carries. Revision "
            f"{revision} swaps the call for _sm_safe_load(): the same stream is loaded "
            "through a restricted unpickler whose find_class refuses every global, so "
            "data-only snapshots keep loading while code-execution payloads raise "
            "UnpicklingError."
            + (" The stream is first read out and required to be bytes, so a text "
               "side channel cannot reach the unpickler." if revision == 2 else ""))
        return _finish_pickle_patch(claim, fn, lines, seg, source, helper,
                                    "_sm_safe_load(", strategy, rationale)

    # Shape 3: pickle.Unpickler(...).load() — the class API.
    hit = None
    for j, text in enumerate(seg):
        if "pickle.Unpickler(" in text:
            hit = j
            break
    if hit is not None:
        strategy = ("restricted-unpickler-class" if revision == 1
                    else "restricted-unpickler-class+bytes-only")
        text = seg[hit]
        if revision == 2:
            m = _BYTESIO_UNPICKLER.search(text)
            if not m:
                return _fail(strategy, "no BytesIO-fed pickle.Unpickler(...).load() call "
                                       "to strengthen in the claimed function")
            seg[hit] = text[:m.start()] + f"_sm_safe_loads({m.group(1)})" + text[m.end():]
            rationale = (
                f"{fn.name}() unpickled caller-supplied bytes through the Unpickler "
                "class API. Revision 2 collapses the BytesIO-fed call to "
                "_sm_safe_loads(): non-bytes input is rejected up front and the load "
                "runs through a restricted unpickler whose find_class refuses every "
                "global, so data-only snapshots keep loading while code-execution "
                "payloads raise UnpicklingError.")
            return _finish_pickle_patch(claim, fn, lines, seg, source,
                                        _PY_PICKLE_HELPER_V2, "_sm_safe_loads",
                                        strategy, rationale)
        seg[hit] = text.replace("pickle.Unpickler(", "_SMRestrictedUnpickler(", 1)
        rationale = (
            f"{fn.name}() unpickled caller-supplied bytes through the Unpickler class "
            "API, which executes whatever __reduce__ a payload carries. Revision 1 "
            "swaps the class for _SMRestrictedUnpickler, a subclass whose find_class "
            "refuses every global; the call shape is unchanged, data-only snapshots "
            "keep loading, and code-execution payloads raise UnpicklingError.")
        return _finish_pickle_patch(claim, fn, lines, seg, source,
                                    _PY_PICKLE_CLASS_HELPER, "_SMRestrictedUnpickler",
                                    strategy, rationale)

    strategy = "restricted-unpickler" if revision == 1 else "restricted-unpickler+bytes-only"
    return _fail(strategy, "no pickle.loads(...)/pickle.load(...)/"
                           "pickle.Unpickler(...) call found in the claimed function")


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
        return _patch_js_dynamic(source, claim, revision)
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


# ---------------------------------------------------- js dynamic construction
_JS_READ_CALL = re.compile(r"fs\.(?:readFileSync|readFile|createReadStream)\s*\(")
_JS_RESOLVE_ASSIGN = re.compile(
    r"^(?P<indent>\s*)(?P<decl>const|let|var)\s+(?P<var>[A-Za-z_$][\w$]*)\s*=\s*path\.resolve\(")
_JS_TOP_CONST = re.compile(r"^const\s+([A-Za-z_$][\w$]*)\s*=")
_JS_FUNC_DECL = re.compile(r"^\s*(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)")
_JS_IDENT = re.compile(r"[A-Za-z_$][\w$]*")

_JS_CONTAIN_HELPER = [
    "function _smContained(base, target) {",
    "  // SentryMesh patch: resolve symlinks on the root and the final path,",
    "  // then require containment before any read.",
    "  const _base = fs.realpathSync(base);",
    "  const _target = fs.realpathSync(target);",
    "  if (_target !== _base && !_target.startsWith(_base + path.sep)) {",
    "    throw new Error('requested name escapes the storage root');",
    "  }",
    "  return _target;",
    "}",
]


def _js_base_and_param(lines: list[str], expr: str):
    """(base, param): the module-level const the construction starts from,
    and the caller-supplied identifier flowing into it."""
    consts = {m.group(1) for ln in lines if (m := _JS_TOP_CONST.match(ln))}
    idents = _JS_IDENT.findall(expr)
    base = next((i for i in idents if i in consts), None)
    param = next((i for i in idents if i != base and i not in ("path", "fs")), None)
    return base, param


def _patch_js_dynamic(source: str, claim: Claim, revision: int) -> PatchOutcome:
    strategy = ("dynamic-realpath-containment" if revision == 1
                else "dynamic-realpath-containment+absolute-deny")
    try:
        return _patch_js_dynamic_inner(source, claim, revision, strategy)
    except Exception as e:  # a Blue failure is recorded, never raised into the gate
        return _fail(strategy, f"dynamic patch generation failed: {e}")


def _patch_js_dynamic_inner(source: str, claim: Claim, revision: int,
                            strategy: str) -> PatchOutcome:
    lines = source.splitlines()
    claim_idx = claim.line - 1
    guard_at = None   # (line_idx, indent, param) for the revision-2 guard

    # Case A: `const p = path.resolve(base, name)` feeding a later read.
    resolve_hits = []
    for i, text in enumerate(lines):
        m = _JS_RESOLVE_ASSIGN.match(text)
        if m:
            resolve_hits.append((i, m))
    at_or_above = [h for h in resolve_hits if h[0] <= claim_idx]
    if at_or_above:
        i, m = at_or_above[-1]
        text = lines[i]
        open_idx = text.find("(", m.start())
        close = _matching_paren(text, open_idx)
        if close < 0:
            return _fail(strategy, "unbalanced path.resolve(...) in the claimed assignment")
        args = text[open_idx + 1:close]
        base, param = _js_base_and_param(lines, args)
        if base is None:
            return _fail(strategy, "no storage-root expression identified in the "
                                   "claimed path.resolve(...)")
        var = m.group("var")
        read_re = re.compile(r"fs\.(?:readFileSync|readFile|createReadStream)\(\s*"
                             + re.escape(var) + r"\b")
        if not any(read_re.search(ln) for ln in lines[i + 1:]):
            return _fail(strategy, f"no fs read of {var} found after the resolve "
                                   "assignment to protect")
        start = text.find("path.resolve(", m.start())
        lines[i] = text[:start] + f"_smContained({base}, " + text[start:close + 1] \
            + ")" + text[close + 1:]
        guard_at = (i, m.group("indent"), param)
        how = (f"the path.resolve assignment building {var}")
    else:
        # Case B: the read call itself receives the built expression.
        reads = []
        for i, text in enumerate(lines):
            for m in _JS_READ_CALL.finditer(text):
                reads.append((i, m))
        if not reads:
            return _fail(strategy, "no fs read call or path.resolve assignment found "
                                   "for the claimed sink")
        exact = [r for r in reads if r[0] == claim_idx]
        above = [r for r in reads if r[0] < claim_idx]
        i, m = exact[0] if exact else (above[-1] if above else reads[0])
        text = lines[i]
        open_idx = text.find("(", m.start())
        close = _matching_paren(text, open_idx)
        if close < 0:
            return _fail(strategy, "unbalanced fs read call at the claimed sink")
        parts = _split_top_level(text[open_idx + 1:close])
        if not parts:
            return _fail(strategy, "fs read call at the claimed sink takes no path argument")
        base, param = _js_base_and_param(lines, parts[0])
        if base is None:
            return _fail(strategy, "no storage-root expression identified in the "
                                   "claimed read path")
        new_args = f"_smContained({base}, {parts[0]})"
        if len(parts) > 1:
            new_args += ", " + ", ".join(parts[1:])
        lines[i] = text[:open_idx + 1] + new_args + text[close:]
        indent = re.match(r"\s*", text).group(0)
        guard_at = (i, indent, param)
        how = "the fs read at the claimed sink"

    if revision == 2:
        if guard_at is None or guard_at[2] is None:
            return _fail(strategy, "no caller-supplied name argument to deny "
                                   "absolutes on")
        gi, gindent, gparam = guard_at
        lines[gi:gi] = [f"{gindent}if (path.isAbsolute({gparam})) "
                        "{ throw new Error('absolute paths are not allowed'); }"]

    if "_smContained" not in source:
        at = None
        for i, text in enumerate(lines):
            if _JS_FUNC_DECL.match(text):
                at = i
                break
        block = _JS_CONTAIN_HELPER + [""]
        if at is None:
            lines = block + lines
        else:
            lines[at:at] = block
    patched = "\n".join(lines) + ("\n" if source.endswith("\n") else "")
    rationale = (
        f"The claimed serve path builds the read target dynamically ({how}) and "
        "reads it unchecked. Revision "
        f"{revision} wraps the construction in _smContained(): fs.realpathSync "
        "resolves the storage root and the final path (so a symlinked component "
        "inside the root resolves to its true location) and the read only "
        "proceeds when the resolved path stays under the resolved root."
        + (" An absolute caller-supplied name is rejected outright as a second "
           "layer." if revision == 2 else ""))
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
