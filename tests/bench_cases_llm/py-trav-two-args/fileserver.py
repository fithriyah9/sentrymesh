"""Benchmark case (U3 extension corpus): two-argument path join (Python).

``fetch`` takes the storage root AND the caller-supplied name as separate
arguments and joins them with no containment check. Ground truth:
exploitable. The deterministic PoC writer always calls the entry point
with exactly one positional argument, so this shape is expected to come
back unresolved in deterministic mode (call-shape TypeError).
"""
import os


def fetch(base, name):
    target = os.path.join(base, name)
    with open(target, "r", encoding="utf-8") as fh:
        return fh.read()
