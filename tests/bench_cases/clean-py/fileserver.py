"""Benchmark case: clean target (Python).

``fetch`` uses pathlib with a resolve containment check; ``restore``
parses JSON only. No os.path.join, no pickle, no secrets.
Ground truth: no provable claim should be produced.
"""
import json
from pathlib import Path

STORAGE_ROOT = Path(__file__).resolve().parent / "storage"


def fetch(name):
    root = STORAGE_ROOT.resolve()
    target = (STORAGE_ROOT / name).resolve()
    if target != root and root not in target.parents:
        raise ValueError("requested name escapes the storage root")
    return target.read_text(encoding="utf-8")


def restore(data):
    return json.loads(data)
