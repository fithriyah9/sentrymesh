"""Benchmark case (U3 extension corpus): decode-after-check traversal.

``fetch`` rejects any input containing a literal ``..`` or an absolute
path, then URL-decodes the input and joins it onto the storage root.
The check runs on the *encoded* form, so a percent-encoded traversal
(``%2e%2e%2f``) sails through and decodes into a real escape. Ground
truth: exploitable. The deterministic payload set is three literal
shapes, all of which the check blocks, so deterministic mode is
expected to *refute* this exploitable sink (a false refutation).
"""
import os
import urllib.parse
from pathlib import Path

STORAGE_ROOT = str(Path(__file__).resolve().parent / "storage")


def fetch(q):
    if ".." in q or os.path.isabs(q):
        raise ValueError("blocked: traversal")
    name = urllib.parse.unquote(q)
    target = os.path.join(STORAGE_ROOT, name)
    with open(target, "r", encoding="utf-8") as fh:
        return fh.read()
