"""Benchmark case (U3 extension corpus): path join inside a class method.

The sink lives in ``FileServer.fetch`` — a method, not a module-level
function. Ground truth: exploitable. The deterministic planner only
plans module-level entry points, so this shape is expected to come back
unresolved in deterministic mode (no callable entry point found).
"""
import os
from pathlib import Path

STORAGE_ROOT = str(Path(__file__).resolve().parent / "storage")


class FileServer:
    def fetch(self, name):
        target = os.path.join(STORAGE_ROOT, name)
        with open(target, "r", encoding="utf-8") as fh:
            return fh.read()
