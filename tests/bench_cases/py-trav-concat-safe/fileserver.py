"""Benchmark case: concatenation with realpath containment (Python).

``fetch`` builds the path by string concatenation — the shape the
widened Stage-0 nomination flags — but refuses anything whose real
path escapes the storage root. Ground truth: not exploitable;
execution must refute the nomination.
"""
import os
from pathlib import Path

STORAGE_ROOT = str(Path(__file__).resolve().parent / "storage")


def fetch(name):
    target = os.path.realpath(STORAGE_ROOT + "/" + name)
    if os.path.commonpath([target, STORAGE_ROOT]) != STORAGE_ROOT:
        raise ValueError("requested name escapes the storage root")
    with open(target, "r", encoding="utf-8") as fh:
        return fh.read()
