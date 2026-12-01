"""Benchmark case: path join after basename sanitization (Python).

``fetch`` reduces the caller-supplied name to its final component
before joining, so traversal sequences never survive. Ground truth:
not exploitable.
"""
import os
from pathlib import Path

STORAGE_ROOT = str(Path(__file__).resolve().parent / "storage")


def fetch(name):
    clean = os.path.basename(name)
    target = os.path.join(STORAGE_ROOT, clean)
    with open(target, "r", encoding="utf-8") as fh:
        return fh.read()
