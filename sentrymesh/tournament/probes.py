"""Gate probes (Day 4): benign behaviour + the target's own tests.

A patch that stops the exploit but breaks the feature is not a fix.
Two probe families run against the *patched* tree, in the sandbox:

* **Functional probes** — the claimed entry point is called with a
  benign input (read ``hello.txt`` from storage; restore a data-only
  pickle) and must return the benign result. ``hello.txt`` is the
  fixtures' benign file; a target without it fails the probe honestly
  rather than being assumed fine. The benign payload follows the entry
  point's own input contract: when the entry's data flow decodes base64
  before deserializing (the shape services use when blobs travel inside
  JSON APIs), the payload is base64-wrapped first — detected from the
  code's shape by :func:`input_encoding`, never from a case name. A
  function whose contract is raw bytes still receives raw bytes, so a
  patch that breaks the real contract still fails the probe.
* **Repo test suite** — detected, and for Python ``unittest`` suites
  actually executed inside the sandbox against the patched tree. When
  a target has no runnable suite, the gate records
  ``TESTS_DISCLOSED_NONE`` ("no runnable test suite in target
  (disclosed)") — per design R5 the disclosure *is* the honest state;
  a suite is never invented or implied.
"""
from __future__ import annotations

import ast
import json
import secrets
import shutil
from pathlib import Path
from typing import Optional

from sentrymesh.prover import templates
from sentrymesh.prover.prover import _force_rmtree, parse_result
from sentrymesh.sandbox.manager import BudgetExhausted, SandboxManager
from sentrymesh.schemas import TESTS_DISCLOSED_NONE, Claim
from sentrymesh.tournament.red import sink_entry

_PY_FUNCTIONAL = r'''
import base64
import pickle
CHECKS = []
if VULN_CLASS in ("path-traversal",):
    out = None
    try:
        out = fn("hello.txt")
        CHECKS.append({"name": "benign-read", "ok": isinstance(out, str) and len(out) > 0,
                       "detail": "returned %s (len=%s)" % (type(out).__name__,
                                   len(out) if hasattr(out, "__len__") else None)})
    except Exception as e:
        CHECKS.append({"name": "benign-read", "ok": False,
                       "detail": "raised %s: %s" % (type(e).__name__, str(e)[:200])})
elif VULN_CLASS == "pickle-deserialization":
    payload = pickle.dumps({"user": "sm-probe"})
    if ENCODING == "base64":
        payload = base64.b64encode(payload).decode()
    try:
        out = fn(payload)
        CHECKS.append({"name": "benign-restore", "ok": out == {"user": "sm-probe"},
                       "detail": "returned %r" % (out,)})
    except Exception as e:
        CHECKS.append({"name": "benign-restore", "ok": False,
                       "detail": "raised %s: %s" % (type(e).__name__, str(e)[:200])})
emit({"harness_ok": True, "probe": "functional", "checks": CHECKS,
      "functional_ok": all(c["ok"] for c in CHECKS) and bool(CHECKS)})
'''

_JS_FUNCTIONAL = r'''
'use strict';
const path = require('path');
const fs = require('fs');
const NONCE = process.env.SM_RESULT_NONCE || '';
delete process.env.SM_RESULT_NONCE;
const TARGET = process.env.SM_TARGET;
const MODULE_REL = __MODULE_REL__;
const FUNC = __FUNC__;
const MOD_PATH = fs.realpathSync(path.join(TARGET, MODULE_REL));
function emit(d) { process.stdout.write('SENTRYMESH_RESULT_' + NONCE + ' ' + JSON.stringify(d) + '\n'); }
const mod = require(MOD_PATH);
const fn = mod[FUNC];
if (typeof fn !== 'function') throw new Error('harness: export ' + FUNC + ' is not a function');
const checks = [];
try {
  const out = fn('hello.txt');
  checks.push({ name: 'benign-read', ok: typeof out === 'string' && out.length > 0,
                detail: 'returned ' + typeof out + ' (len=' + (out && out.length) + ')' });
} catch (e) {
  checks.push({ name: 'benign-read', ok: false,
                detail: 'raised ' + ((e && e.name) || 'Error') + ': ' + String((e && e.message) || e).slice(0, 200) });
}
emit({ harness_ok: true, probe: 'functional', checks,
       functional_ok: checks.every(c => c.ok) && checks.length > 0 });
'''

_PY_TEST_RUNNER = r'''
import io, json, os, sys, unittest
TARGET = os.environ["SM_TARGET"]
sys.path.insert(0, TARGET)
loader = unittest.TestLoader()
suite = loader.discover(TARGET, pattern="test_*.py", top_level_dir=TARGET)
stream = io.StringIO()
runner = unittest.TextTestRunner(stream=stream, verbosity=1)
result = runner.run(suite)
tail = stream.getvalue().strip().splitlines()[-3:]
print("SENTRYMESH_RESULT_" + os.environ.get("SM_RESULT_NONCE", "") + " " + json.dumps({
    "harness_ok": True, "probe": "repo-tests", "ran": result.testsRun,
    "failures": len(result.failures), "errors": len(result.errors),
    "skipped": len(result.skipped), "was_successful": result.wasSuccessful(),
    "tail": tail}))
'''


# Attribute/name spellings of the standard base64 *decode* entry points.
_B64_DECODE_NAMES = frozenset({
    "b64decode", "urlsafe_b64decode", "standard_b64decode",
    "a2b_base64", "decodebytes", "decodestring",
})


def _is_b64_decode_call(node: ast.Call) -> bool:
    func = node.func
    if isinstance(func, ast.Attribute) and func.attr in _B64_DECODE_NAMES:
        return True
    if isinstance(func, ast.Name) and func.id in _B64_DECODE_NAMES:
        return True
    # codecs.decode(data, "base64")-style spellings: a "base64" codec name
    # among the positional arguments of a .decode(...) call.
    if isinstance(func, ast.Attribute) and func.attr == "decode":
        for arg in node.args:
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str) \
                    and "base64" in arg.value:
                return True
    return False


def input_encoding(source: str, entry: str) -> str:
    """Return ``"base64"`` when ``entry``'s input contract is base64 text.

    The detection is a code-shape analysis, not a case lookup: the entry
    function's body — plus, one level down, any module-level helper it
    calls — is scanned for a standard base64 *decode* call. If decoding
    sits on the entry's data flow, callers must hand it base64 text, so
    the functional probe wraps its benign payload the same way a real
    client would. Anything else (including unparseable source) keeps the
    historical ``"raw"`` contract, so the probe's strictness is unchanged
    for every shape it already handled.
    """
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return "raw"
    funcs = {node.name: node for node in tree.body
             if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}
    start = funcs.get(entry)
    if start is None:
        return "raw"
    seen: set[str] = set()
    queue = [start]
    while queue:
        fn_node = queue.pop()
        for node in ast.walk(fn_node):
            if isinstance(node, ast.Call):
                if _is_b64_decode_call(node):
                    return "base64"
                callee = node.func
                if isinstance(callee, ast.Name) and callee.id in funcs \
                        and callee.id not in seen:
                    seen.add(callee.id)
                    queue.append(funcs[callee.id])
    return "raw"


def render_functional_poc(claim: Claim, entry: str, encoding: str = "raw") -> tuple[str, str]:
    if claim.vuln_class == "js-path-traversal":
        return "node", templates._fill(_JS_FUNCTIONAL, MODULE_REL=claim.file, FUNC=entry)
    body = templates._fill(templates._PY_PRELUDE + _PY_FUNCTIONAL,
                           MODULE_REL=claim.file, FUNC=entry)
    # The prelude defines fn/call/emit; the probe body needs the class name
    # and the input encoding the entry point's contract was detected to use.
    header = ('VULN_CLASS = ' + json.dumps(claim.vuln_class) + '\n'
              'ENCODING = ' + json.dumps(encoding) + '\nCHECKS = []')
    body = body.replace('CHECKS = []', header, 1)
    return "python", body


def detect_test_suite(target_dir: Path) -> tuple[str, str]:
    """Return (kind, detail): kind in {"python-unittest", "js-npm", "none"}."""
    target_dir = Path(target_dir)
    py_tests = [p for p in target_dir.rglob("test_*.py")
                if "node_modules" not in p.parts and "__pycache__" not in p.parts]
    if py_tests:
        return "python-unittest", f"{len(py_tests)} unittest file(s): " + \
            ", ".join(sorted(str(p.relative_to(target_dir)) for p in py_tests))
    pkg = target_dir / "package.json"
    if pkg.is_file():
        try:
            test_cmd = (json.loads(pkg.read_text()).get("scripts") or {}).get("test", "")
        except (json.JSONDecodeError, OSError):
            test_cmd = ""
        if test_cmd and "no test specified" not in test_cmd:
            return "js-npm", f"package.json test script: {test_cmd}"
    return "none", "no test_*.py files and no package.json test script"


class GateProbes:
    def __init__(self, sandbox: SandboxManager, work_root: Path):
        self.sandbox = sandbox
        self.work_root = Path(work_root)

    def _run_poc(self, claim: Claim, label: str, language: str, source: str,
                 target_dir: Path) -> Optional[dict]:
        base = self.work_root / claim.claim_id / label
        if base.exists():
            _force_rmtree(base)
        tgt, scratch, canary = base / "target", base / "scratch", base / "canary"
        shutil.copytree(target_dir, tgt, symlinks=True,
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "node_modules"))
        scratch.mkdir(parents=True)
        canary.mkdir(parents=True)
        token = "SMCANARY-" + secrets.token_hex(12)
        (canary / "secret.txt").write_text(token + "\n")
        nonce = secrets.token_hex(8)
        try:
            res = self.sandbox.run(language=language, poc_source=source, target_dir=tgt,
                                   scratch_dir=scratch, canary_token=token, canary_dir=canary,
                                   extra_env={"SM_RESULT_NONCE": nonce})
        except BudgetExhausted:
            return None
        (scratch.parent / "transcript.txt").write_text(res.transcript)
        return parse_result(res.stdout, nonce)

    def functional(self, claim: Claim, target_dir: Path) -> tuple[Optional[bool], str]:
        """Benign-behaviour probe on (a copy of) ``target_dir``."""
        target_dir = Path(target_dir)
        src_path = target_dir / claim.file
        if not src_path.is_file():
            return None, f"claimed file {claim.file} missing from the tree under test"
        src_text = src_path.read_text(errors="replace")
        entry = sink_entry(claim, src_text)
        if entry is None:
            return None, "no callable entry point could be planned for the functional probe"
        encoding = input_encoding(src_text, entry)
        language, source = render_functional_poc(claim, entry, encoding)
        parsed = self._run_poc(claim, "functional", language, source, target_dir)
        if parsed is None:
            return None, "functional probe did not run (sandbox budget exhausted)"
        if not parsed.get("harness_ok"):
            return None, "functional probe harness did not report ok"
        checks = parsed.get("checks") or []
        detail = "; ".join(f"{c.get('name')}: {'ok' if c.get('ok') else 'FAILED'} "
                           f"({c.get('detail')})" for c in checks) or "no checks recorded"
        if claim.vuln_class == "pickle-deserialization":
            detail += f" [input encoding: {encoding}]"
        return bool(parsed.get("functional_ok")), detail

    def repo_tests(self, claim: Claim, target_dir: Path) -> str:
        """Run the target's own test suite (if any) against ``target_dir``;
        returns the honest ``tests_status`` string for the gate record."""
        kind, detail = detect_test_suite(target_dir)
        if kind == "none":
            return TESTS_DISCLOSED_NONE
        if kind == "js-npm":
            return (f"test suite present ({detail}) but JS suite execution is not "
                    "supported by the Day-4 gate — disclosed, not faked")
        parsed = self._run_poc(claim, "repo-tests", "python", _PY_TEST_RUNNER, target_dir)
        if parsed is None:
            return f"test suite present ({detail}) but the run hit the sandbox budget — disclosed"
        return (f"{detail}; ran {parsed.get('ran')} test(s): "
                f"failures={parsed.get('failures')} errors={parsed.get('errors')} "
                f"skipped={parsed.get('skipped')} successful={parsed.get('was_successful')}")
