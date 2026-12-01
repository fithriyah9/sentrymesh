"""Benchmark case: safe deserialization only (Python).

``restore_blob`` parses JSON. There is no pickle anywhere in this
target. Ground truth: no provable claim should be produced.
"""
import json


def restore_blob(data):
    return json.loads(data)
