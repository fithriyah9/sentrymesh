"""Unit tests for the functional probe's input-encoding detection.

The gate's benign probe must speak the entry point's own input contract:
a function that base64-decodes its argument before deserializing is fed
base64 text by real clients, so the probe wraps its payload the same
way. Detection is by code shape (a base64 *decode* call on the entry's
data flow), never by case or function name — these tests pin that
general behaviour, including the shapes that must stay ``"raw"``.
"""
import unittest

from sentrymesh.schemas import Claim
from sentrymesh.tournament.probes import input_encoding, render_functional_poc


class InputEncodingTests(unittest.TestCase):
    def test_direct_b64decode_in_entry_is_base64(self):
        src = (
            "import base64, pickle\n"
            "def restore(data):\n"
            "    return pickle.loads(base64.b64decode(data, validate=True))\n"
        )
        self.assertEqual(input_encoding(src, "restore"), "base64")

    def test_raw_pickle_loads_stays_raw(self):
        src = (
            "import pickle\n"
            "def restore(data):\n"
            "    return pickle.loads(data)\n"
        )
        self.assertEqual(input_encoding(src, "restore"), "raw")

    def test_decode_in_helper_called_by_entry_is_base64(self):
        src = (
            "import base64, pickle\n"
            "def _unwrap(data):\n"
            "    return base64.b64decode(data)\n"
            "def restore(data):\n"
            "    return pickle.loads(_unwrap(data))\n"
        )
        self.assertEqual(input_encoding(src, "restore"), "base64")

    def test_decode_in_unrelated_function_stays_raw(self):
        src = (
            "import base64, pickle\n"
            "def _icon(data):\n"
            "    return base64.b64decode(data)\n"
            "def restore(data):\n"
            "    return pickle.loads(data)\n"
        )
        self.assertEqual(input_encoding(src, "restore"), "raw")

    def test_urlsafe_and_from_import_spellings_are_base64(self):
        src_attr = (
            "import base64, pickle\n"
            "def restore(data):\n"
            "    return pickle.loads(base64.urlsafe_b64decode(data))\n"
        )
        self.assertEqual(input_encoding(src_attr, "restore"), "base64")
        src_name = (
            "from base64 import b64decode\n"
            "import pickle\n"
            "def restore(data):\n"
            "    return pickle.loads(b64decode(data))\n"
        )
        self.assertEqual(input_encoding(src_name, "restore"), "base64")

    def test_codecs_decode_base64_is_base64(self):
        src = (
            "import codecs, pickle\n"
            "def restore(data):\n"
            "    return pickle.loads(codecs.decode(data, 'base64'))\n"
        )
        self.assertEqual(input_encoding(src, "restore"), "base64")

    def test_unparseable_source_and_missing_entry_stay_raw(self):
        self.assertEqual(input_encoding("def broken(:\n", "restore"), "raw")
        src = "import pickle\ndef other(data):\n    return pickle.loads(data)\n"
        self.assertEqual(input_encoding(src, "restore"), "raw")

    def test_encode_call_does_not_count_as_decode(self):
        src = (
            "import base64, pickle\n"
            "def restore(data):\n"
            "    blob = base64.b64encode(data)\n"
            "    return pickle.loads(data)\n"
        )
        self.assertEqual(input_encoding(src, "restore"), "raw")


class RenderFunctionalPocTests(unittest.TestCase):
    def _claim(self) -> Claim:
        return Claim(
            claim_id="t-pickle",
            vuln_class="pickle-deserialization",
            file="blobstore.py",
            line=13,
            description="test claim",
            severity="high",
            code_slice="pickle.loads(...)",
        )

    def test_base64_encoding_is_baked_into_probe(self):
        language, body = render_functional_poc(self._claim(), "restore_blob", "base64")
        self.assertEqual(language, "python")
        self.assertIn('ENCODING = "base64"', body)
        self.assertIn("base64.b64encode(payload)", body)

    def test_default_encoding_is_raw(self):
        _, body = render_functional_poc(self._claim(), "restore_blob")
        self.assertIn('ENCODING = "raw"', body)


if __name__ == "__main__":
    unittest.main()
