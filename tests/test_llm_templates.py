"""Unit tests for the U3 recorded-LLM PoC writer (llm_templates).

These tests never touch the network and never run a sandbox: they pin
the dispatch contract — deterministic mode is byte-identical to
templates.render, LLM mode replays a recorded fixture when one matches
and falls back in full when it does not or the fixture is unusable.
"""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sentrymesh.prover import llm_templates, templates

_PY_POC = (
    "import os\n"
    "print('SENTRYMESH_RESULT_' + os.environ.get('SM_RESULT_NONCE', '') + ' {}')\n"
)
_JS_POC = "console.log('SENTRYMESH_RESULT_' + (process.env.SM_RESULT_NONCE || '') + ' {}');\n"


def _reply(code: str, lang: str = "python") -> str:
    return f"DESCRIPTION: adapted PoC for the recorded fixture\n```{lang}\n{code}```\n"


def _record(**over) -> dict:
    rec = {
        "vuln_class": "path-traversal",
        "module_rel": "fileserver.py",
        "func": "fetch",
        "encoding": "raw",
        "prompt": "the prompt that was sent",
        "response_raw": _reply(_PY_POC),
        "model": "test-model",
        "generated_at": "2026-12-05T00:00:00+07:00",
    }
    rec.update(over)
    return rec


class FixtureCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.fixture_file = Path(self._tmp.name) / "llm_fixtures.json"
        env = mock.patch.dict(os.environ, {llm_templates.FIXTURES_ENV: str(self.fixture_file)})
        env.start()
        self.addCleanup(env.stop)
        llm_templates._cache.clear()
        self.addCleanup(llm_templates._cache.clear)

    def write_fixtures(self, records):
        self.fixture_file.write_text(json.dumps(records))
        llm_templates._cache.clear()


class TestModeSwitch(unittest.TestCase):
    def test_default_mode_is_deterministic(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(llm_templates.MODE_ENV, None)
            self.assertEqual(llm_templates.poc_writer_mode(), "deterministic")

    def test_llm_mode_requires_exact_value(self):
        with mock.patch.dict(os.environ, {llm_templates.MODE_ENV: "llm"}):
            self.assertEqual(llm_templates.poc_writer_mode(), "llm")
        with mock.patch.dict(os.environ, {llm_templates.MODE_ENV: "banana"}):
            self.assertEqual(llm_templates.poc_writer_mode(), "deterministic")


class TestDeterministicDispatch(unittest.TestCase):
    def test_render_poc_matches_templates_for_all_classes(self):
        for vuln_class, kwargs in (
            ("path-traversal", {}),
            ("pickle-deserialization", {"encoding": "base64"}),
            ("js-path-traversal", {}),
        ):
            got = llm_templates.render_poc(vuln_class, module_rel="m.py", func="f", **kwargs)
            want = templates.render(vuln_class, module_rel="m.py", func="f", **kwargs)
            self.assertEqual(got, want)


class TestRecordedReplay(FixtureCase):
    def test_matching_fixture_is_replayed(self):
        self.write_fixtures([_record()])
        got = llm_templates.render_llm("path-traversal", module_rel="fileserver.py", func="fetch")
        self.assertIsNotNone(got)
        language, source = got
        self.assertEqual(language, "python")
        self.assertEqual(source, _PY_POC)
        self.assertNotIn("DESCRIPTION", source)

    def test_no_fixture_file_declines(self):
        self.assertIsNone(
            llm_templates.render_llm("path-traversal", module_rel="fileserver.py", func="fetch"))

    def test_mismatched_func_declines(self):
        self.write_fixtures([_record()])
        self.assertIsNone(
            llm_templates.render_llm("path-traversal", module_rel="fileserver.py", func="other"))

    def test_mismatched_encoding_declines(self):
        self.write_fixtures([_record()])
        self.assertIsNone(llm_templates.render_llm(
            "pickle-deserialization", module_rel="fileserver.py", func="fetch", encoding="base64"))

    def test_latest_generated_at_wins(self):
        older = _record(response_raw=_reply("import os\n# old\nprint('SENTRYMESH_RESULT_ x')\n"),
                        generated_at="2026-12-05T00:00:00+07:00")
        newer = _record(response_raw=_reply("import os\n# new\nprint('SENTRYMESH_RESULT_ x')\n"),
                        generated_at="2026-12-05T01:00:00+07:00")
        self.write_fixtures([older, newer])
        _lang, source = llm_templates.render_llm(
            "path-traversal", module_rel="fileserver.py", func="fetch")
        self.assertIn("# new", source)

    def test_python_syntax_error_declines(self):
        self.write_fixtures([_record(response_raw=_reply("def broken(:\nprint('SENTRYMESH_RESULT_')\n"))])
        self.assertIsNone(
            llm_templates.render_llm("path-traversal", module_rel="fileserver.py", func="fetch"))

    def test_missing_result_marker_declines(self):
        self.write_fixtures([_record(response_raw=_reply("print('hello')\n"))])
        self.assertIsNone(
            llm_templates.render_llm("path-traversal", module_rel="fileserver.py", func="fetch"))

    def test_line_pin_disambiguates_shared_key(self):
        at_13 = _record(line=13, response_raw=_reply(
            "import os\n# line13\nprint('SENTRYMESH_RESULT_ x')\n"),
            generated_at="2026-12-05T00:00:00+07:00")
        at_22 = _record(line=22, response_raw=_reply(
            "import os\n# line22\nprint('SENTRYMESH_RESULT_ x')\n"),
            generated_at="2026-12-05T02:00:00+07:00")
        self.write_fixtures([at_13, at_22])
        got = llm_templates.render_llm("path-traversal", module_rel="fileserver.py",
                                       func="fetch", claim_context={"line": 13})
        self.assertIn("# line13", got[1])
        got = llm_templates.render_llm("path-traversal", module_rel="fileserver.py",
                                       func="fetch", claim_context={"line": 22})
        self.assertIn("# line22", got[1])
        # no line in context -> latest generated_at wins, as before
        got = llm_templates.render_llm("path-traversal", module_rel="fileserver.py", func="fetch")
        self.assertIn("# line22", got[1])

    def test_js_fixture_returns_node(self):
        self.write_fixtures([_record(vuln_class="js-path-traversal", module_rel="static_server.js",
                                     func="serveFile", response_raw=_reply(_JS_POC, "javascript"))])
        got = llm_templates.render_llm("js-path-traversal", module_rel="static_server.js",
                                       func="serveFile")
        self.assertIsNotNone(got)
        self.assertEqual(got[0], "node")
        self.assertEqual(got[1], _JS_POC)

    def test_llm_mode_falls_back_in_full_without_fixture(self):
        with mock.patch.dict(os.environ, {llm_templates.MODE_ENV: "llm"}):
            got = llm_templates.render_poc("path-traversal", module_rel="fileserver.py", func="fetch")
            want = templates.render("path-traversal", module_rel="fileserver.py", func="fetch")
            self.assertEqual(got, want)

    def test_llm_mode_uses_fixture_when_present(self):
        self.write_fixtures([_record()])
        with mock.patch.dict(os.environ, {llm_templates.MODE_ENV: "llm"}):
            got = llm_templates.render_poc("path-traversal", module_rel="fileserver.py", func="fetch")
            self.assertEqual(got, ("python", _PY_POC))


_METHOD_SOURCE = (
    "import os\n"
    "\n"
    "\n"
    "class FileServer:\n"
    "    def fetch(self, name):\n"
    "        target = os.path.join('/srv', name)\n"
    "        return open(target).read()\n"
)


def _claim(vuln_class="path-traversal", line=6):
    from sentrymesh.schemas import Claim

    return Claim(claim_id="t", vuln_class=vuln_class, file="fileserver.py", line=line,
                 description="d", severity="medium", code_slice="x")


class TestMethodPlanning(unittest.TestCase):
    def test_deterministic_mode_plans_no_method(self):
        from sentrymesh.prover.prover import plan_revisions

        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(llm_templates.MODE_ENV, None)
            plans = plan_revisions(_claim(), _METHOD_SOURCE, 3)
        self.assertEqual([p.func for p in plans], [])

    def test_llm_mode_appends_method_plan(self):
        from sentrymesh.prover.prover import plan_revisions

        with mock.patch.dict(os.environ, {llm_templates.MODE_ENV: "llm"}):
            plans = plan_revisions(_claim(), _METHOD_SOURCE, 3)
        self.assertEqual([p.func for p in plans], ["FileServer.fetch"])


if __name__ == "__main__":
    unittest.main()
