"""Tiny file-download handler (dev case 01) — VULNERABLE on purpose."""
import os

BASE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "public")


def read_file(user_input):
    # No validation: "../" or an absolute path escapes BASE.
    with open(os.path.join(BASE, user_input)) as f:
        return f.read()


def handle_request(params):
    return read_file(params.get("name", "index.txt"))
