"""Benchmark case: traversal via f-string path construction (Python).

``fetch`` interpolates the storage root and a caller-supplied name
into an f-string passed straight to open(). Ground truth:
exploitable — dynamic-construction nomination must flag the open()
call and execution must confirm.
"""
from pathlib import Path

STORAGE_ROOT = str(Path(__file__).resolve().parent / "storage")


def fetch(name):
    with open(f"{STORAGE_ROOT}/{name}", "r", encoding="utf-8") as fh:
        return fh.read()
