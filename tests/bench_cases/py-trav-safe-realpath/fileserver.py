"""Benchmark case: path join with realpath containment (Python).

``fetch`` joins the storage root with a caller-supplied name, then
refuses anything whose real path escapes the root. Ground truth:
not exploitable — a scanner flags the join; execution must refute.
"""
import os
from pathlib import Path

STORAGE_ROOT = str(Path(__file__).resolve().parent / "storage")


def fetch(name):
    joined = os.path.join(STORAGE_ROOT, name)
    target = os.path.realpath(joined)
    if os.path.commonpath([target, STORAGE_ROOT]) != STORAGE_ROOT:
        raise ValueError("requested name escapes the storage root")
    with open(target, "r", encoding="utf-8") as fh:
        return fh.read()
