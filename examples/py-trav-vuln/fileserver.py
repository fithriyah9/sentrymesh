"""Benchmark case: vulnerable path join (Python).

``fetch`` joins the storage root with a caller-supplied name and reads
it back with no containment check. Ground truth: exploitable.
"""
import os
from pathlib import Path

def _sm_contained_join(base, name):
    """SentryMesh patch: resolve base+name and require containment."""
    _base = os.path.realpath(base)
    _target = os.path.realpath(os.path.join(_base, name))
    if os.path.commonpath([_target, _base]) != _base:
        raise ValueError("requested name escapes the storage root")
    return _target

STORAGE_ROOT = str(Path(__file__).resolve().parent / "storage")


def fetch(name):
    target = _sm_contained_join(STORAGE_ROOT, name)
    with open(target, "r", encoding="utf-8") as fh:
        return fh.read()
