"""File download helpers for a small report server (Day-2 e2e fixture).

``download`` joins the storage root with a caller-supplied name and reads
it back with no containment check. ``download_safe`` does the same job
with a realpath containment check. A pattern scanner flags both; only
execution can tell them apart.
"""
import os
from pathlib import Path

STORAGE_ROOT = str(Path(__file__).resolve().parent / "storage")


def download(name):
    target = os.path.join(STORAGE_ROOT, name)
    with open(target, "r", encoding="utf-8") as fh:
        return fh.read()


def download_safe(name):
    joined = os.path.join(STORAGE_ROOT, name)
    target = os.path.realpath(joined)
    if os.path.commonpath([target, STORAGE_ROOT]) != STORAGE_ROOT:
        raise ValueError("requested name escapes the storage root")
    with open(target, "r", encoding="utf-8") as fh:
        return fh.read()


def dispatch(params):
    return download(params.get("name", "hello.txt"))
