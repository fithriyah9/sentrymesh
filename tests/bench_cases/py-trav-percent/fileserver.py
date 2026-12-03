"""Benchmark case: traversal via %-formatted path construction (Python).

``fetch`` builds the path with printf-style string formatting and
passes it straight to open(). Ground truth: exploitable —
dynamic-construction nomination must flag the open() call and
execution must confirm.
"""
from pathlib import Path

STORAGE_ROOT = str(Path(__file__).resolve().parent / "storage")


def fetch(name):
    with open("%s/%s" % (STORAGE_ROOT, name), "r", encoding="utf-8") as fh:
        return fh.read()
