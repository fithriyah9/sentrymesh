"""Benchmark case: vulnerable path join (Python).

``fetch`` joins the storage root with a caller-supplied name and reads
it back with no containment check. Ground truth: exploitable.
"""
import os
from pathlib import Path

STORAGE_ROOT = str(Path(__file__).resolve().parent / "storage")


def fetch(name):
    target = os.path.join(STORAGE_ROOT, name)
    with open(target, "r", encoding="utf-8") as fh:
        return fh.read()
