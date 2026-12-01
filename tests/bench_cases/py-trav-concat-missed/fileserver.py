"""Benchmark case: traversal by string concatenation (Python).

``fetch`` builds the path with plain string concatenation instead of
os.path.join. Ground truth: exploitable — but the curated Stage-0
ruleset only nominates os.path.join shapes, so the honest expected
outcome is MISSED (no candidate). This case prices that coverage
limit into recall instead of hiding it.
"""
from pathlib import Path

STORAGE_ROOT = str(Path(__file__).resolve().parent / "storage")


def fetch(name):
    target = STORAGE_ROOT + "/" + name
    with open(target, "r", encoding="utf-8") as fh:
        return fh.read()
