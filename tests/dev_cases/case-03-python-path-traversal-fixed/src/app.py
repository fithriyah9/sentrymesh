"""Tiny file-download handler (dev case 03) — same endpoint as case 01, FIXED."""
import os

BASE = os.path.realpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "public"))


def read_file(user_input):
    # Guard: keep only the final path component, then verify containment.
    name = os.path.basename(user_input)
    path = os.path.realpath(os.path.join(BASE, name))
    if os.path.commonpath([BASE, path]) != BASE:
        raise PermissionError("path escapes BASE")
    with open(path) as f:
        return f.read()


def handle_request(params):
    return read_file(params.get("name", "index.txt"))
