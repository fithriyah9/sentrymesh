"""Benchmark case: deserialization via the Unpickler API (Python).

``restore_blob`` feeds caller-supplied bytes to
``pickle.Unpickler(...).load()`` — the same unsafe deserialization
through the class API instead of ``pickle.loads``. Ground truth:
exploitable.
"""
import pickle
from io import BytesIO


def restore_blob(data):
    return pickle.Unpickler(BytesIO(data)).load()
