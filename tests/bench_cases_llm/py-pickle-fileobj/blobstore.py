"""Benchmark case (U3 extension corpus): pickle.load of a file object.

``restore_blob`` expects an uploaded file-like object and unpickles
from it. Ground truth: exploitable — unpickling executes
attacker-chosen code. The deterministic PoC passes raw bytes/str
straight to the entry point, so its benign control fails with a
TypeError (pickle.load needs a file with read/readline) and the claim
is expected to come back unresolved in deterministic mode. An adapted
PoC wraps the payload in io.BytesIO.
"""
import pickle


def restore_blob(upload):
    return pickle.load(upload)
