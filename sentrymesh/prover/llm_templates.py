"""Recorded-LLM PoC writer (U3) — a second PoC author behind the same
interface as :mod:`sentrymesh.prover.templates`.

Why this exists: the deterministic templates call every entry point with
one fixed calling shape and a fixed payload set. Sink *shapes* outside
that mould — a two-argument entry point, a class method, a target that
URL-decodes after its traversal check, an async JS handler, a
``pickle.load`` that expects a file object — come back unresolved, or
worse, refuted, in deterministic mode even when the sink is real. An LLM
can read the target's actual signature and write a PoC shaped to it.

Why this is safe: the writer only *proposes* PoC text. Verdicts are born
exclusively from sandbox execution (canary observation in
``SandboxManager`` and ``evaluate_refutation`` in
:mod:`sentrymesh.prover.prover`) — this module never touches the verdict
path. A bad LLM PoC degrades to the ordinary unresolved/refuted
outcomes; it cannot contaminate precision, only move coverage.

Recorded-run design: there is deliberately **no network call in this
module**. LLM generation happens once, out of band (a recorded model
session), and the exchange is stored as a *recorded fixture*: the
exact prompt, the model's raw reply, the model name and the
timestamp. ``render_llm`` replays the fixture. That makes an LLM-mode
run inspectable and re-runnable by a reviewer — the numbers are a
recorded run, not a blind-reproduction claim. The fixtures committed
in ``llm_fixtures.json`` (2026-12-19) name their authoring model and
session in each record; they cover the five extension-corpus shapes
in ``tests/bench_cases_llm`` and nothing else is claimed for them.

Mode selection (explicit, so a dual-mode benchmark is the same command
with one variable changed):

* ``SENTRYMESH_POC_WRITER=deterministic`` (default) — the recorded
  writer is never consulted; behaviour is byte-identical to calling
  ``templates.render`` directly.
* ``SENTRYMESH_POC_WRITER=llm`` — for each plan, ``render_llm`` is tried
  first; on ``None`` (no fixture, unusable fixture, invalid PoC) the
  caller falls back to ``templates.render`` *in full* — never a partial
  merge of the two writers.

Fixture file: a JSON list of records ::

    {"vuln_class": "path-traversal", "module_rel": "fileserver.py",
     "func": "fetch", "encoding": "raw",
     "prompt": "<the exact prompt sent>",
     "response_raw": "<the model's raw reply>",
     "model": "<model name>", "generated_at": "<ISO-8601 timestamp>"}

Location: ``$SENTRYMESH_LLM_FIXTURES`` if set, else
``llm_fixtures.json`` next to this module. A record matches on
``(vuln_class, module_rel, func, encoding)``; if several match, the one
with the latest ``generated_at`` wins.

Reply contract (what ``response_raw`` must look like): one
``DESCRIPTION: ...`` line and exactly one fenced code block holding the
complete PoC. The extracted code must contain the ``SENTRYMESH_RESULT_``
result-line marker (a PoC without it can never produce a verdict) and,
for Python, must compile. Anything else is rejected with ``None``.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Optional

from sentrymesh.prover import templates

MODE_ENV = "SENTRYMESH_POC_WRITER"
FIXTURES_ENV = "SENTRYMESH_LLM_FIXTURES"

_FENCE = re.compile(r"```(?P<lang>[A-Za-z0-9_-]*)\n(?P<code>.*?)```", re.DOTALL)
_RESULT_MARKER = "SENTRYMESH_RESULT_"

# fixture cache: (path, mtime_ns, size) -> records
_cache: dict[tuple[str, int, int], list[dict]] = {}


def poc_writer_mode() -> str:
    """Return the active PoC-writer mode: ``"llm"`` or ``"deterministic"``."""
    return "llm" if os.environ.get(MODE_ENV, "").strip().lower() == "llm" else "deterministic"


def _language_for(vuln_class: str) -> str:
    return "node" if vuln_class.startswith("js-") else "python"


def fixtures_path() -> Path:
    raw = os.environ.get(FIXTURES_ENV, "").strip()
    if raw:
        return Path(raw)
    return Path(__file__).resolve().with_name("llm_fixtures.json")


def _load_records() -> list[dict]:
    path = fixtures_path()
    try:
        st = path.stat()
    except OSError:
        return []
    key = (str(path), st.st_mtime_ns, st.st_size)
    if key in _cache:
        return _cache[key]
    try:
        doc = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return []
    records = doc if isinstance(doc, list) else []
    records = [r for r in records if isinstance(r, dict)]
    _cache.clear()
    _cache[key] = records
    return records


def _extract_poc(response_raw: str, language: str) -> Optional[str]:
    """Pull the PoC source out of a recorded raw reply, or return None."""
    if not isinstance(response_raw, str) or _RESULT_MARKER not in response_raw:
        return None
    blocks = [(m.group("lang").lower(), m.group("code")) for m in _FENCE.finditer(response_raw)]
    code: Optional[str] = None
    if blocks:
        wanted = {"python": {"python", "py", ""}, "node": {"javascript", "js", "node", ""}}[language]
        for lang, body in blocks:
            if lang in wanted and _RESULT_MARKER in body:
                code = body
                break
        if code is None:
            return None
    else:
        code = response_raw
    code = code.strip("\n") + "\n"
    if language == "python":
        try:
            compile(code, "<llm-poc>", "exec")
        except SyntaxError:
            return None
    return code


def render_llm(vuln_class: str, *, module_rel: str, func: str, encoding: str = "raw",
               claim_context: Optional[dict] = None) -> Optional[tuple[str, str]]:
    """Replay a recorded LLM PoC for one plan.

    Returns ``(language, poc_source)`` — the same contract as
    ``templates.render`` — or ``None`` to decline, in which case the
    caller falls back to the deterministic template in full.
    ``claim_context`` (claim id / line / description / code slice) is
    accepted for signature parity with the prep design; recorded
    matching is on the four explicit fields above.
    """
    matches = [r for r in _load_records()
               if r.get("vuln_class") == vuln_class
               and r.get("module_rel") == module_rel
               and r.get("func") == func
               and (r.get("encoding") or "raw") == encoding]
    if not matches:
        return None
    # Optional disambiguation: two claims can share the four key fields
    # (same file/function, different sink lines in different targets). A
    # record may carry an extra "line" field; when the claim context
    # provides a line, records pinned to that line win over unpinned or
    # differently-pinned ones.
    line = (claim_context or {}).get("line")
    if line is not None:
        pinned = [r for r in matches if r.get("line") == line]
        if pinned:
            matches = pinned
    record = max(matches, key=lambda r: str(r.get("generated_at") or ""))
    language = _language_for(vuln_class)
    code = _extract_poc(record.get("response_raw") or "", language)
    if code is None:
        return None
    return language, code


def render_poc(vuln_class: str, *, module_rel: str, func: str, encoding: str = "raw",
               claim_context: Optional[dict] = None) -> tuple[str, str]:
    """Dispatch on ``SENTRYMESH_POC_WRITER``.

    Deterministic mode (the default) is exactly ``templates.render``.
    LLM mode tries the recorded writer first and falls back to
    ``templates.render`` in full whenever it declines.
    """
    if poc_writer_mode() == "llm":
        got = render_llm(vuln_class, module_rel=module_rel, func=func,
                         encoding=encoding, claim_context=claim_context)
        if got is not None:
            return got
    return templates.render(vuln_class, module_rel=module_rel, func=func, encoding=encoding)
