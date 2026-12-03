"""Benchmark case: traversal by string concatenation (Python).

``fetch`` builds the path with plain string concatenation instead
of os.path.join. Ground truth: exploitable. Under the original
Day-5 ruleset this was the corpus's labelled honest MISS (only
os.path.join shapes were nominated). The Day-7 nomination widening
nominates the dynamic construction; execution must confirm it.
"""
from pathlib import Path

STORAGE_ROOT = str(Path(__file__).resolve().parent / "storage")


def fetch(name):
    target = STORAGE_ROOT + "/" + name
    with open(target, "r", encoding="utf-8") as fh:
        return fh.read()
