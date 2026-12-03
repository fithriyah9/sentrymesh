"""Benchmark case: traversal via pathlib construction (Python).

``fetch`` builds the target path with the pathlib ``/`` operator
and reads it with no containment check. Ground truth: exploitable.
"""
from pathlib import Path

STORAGE_ROOT = Path(__file__).resolve().parent / "storage"


def fetch(name):
    return (STORAGE_ROOT / name).read_text(encoding="utf-8")
