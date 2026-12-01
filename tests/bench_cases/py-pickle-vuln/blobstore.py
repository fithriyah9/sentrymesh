"""Benchmark case: unsafe deserialization (Python).

``restore_blob`` unpickles caller-supplied bytes. Ground truth:
exploitable — unpickling executes attacker-chosen code.
"""
import pickle


def restore_blob(data):
    return pickle.loads(data)


def blob_user(data):
    blob = restore_blob(data)
    return blob.get("user", "anonymous")
