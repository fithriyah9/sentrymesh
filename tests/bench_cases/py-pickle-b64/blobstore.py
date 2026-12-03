"""Benchmark case: base64-wrapped pickle deserialization (Python).

``restore_blob`` base64-decodes caller-supplied text and unpickles
the result — the shape services use when serialized blobs travel
inside JSON APIs. Ground truth: exploitable; the Prover's base64
revision exists for exactly this shape and must confirm it.
"""
import base64
import pickle


def restore_blob(data):
    return pickle.loads(base64.b64decode(data, validate=True))
