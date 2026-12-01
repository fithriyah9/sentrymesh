"""Snapshot restore helpers (Day-2 e2e fixture).

``restore_blob`` unpickles caller-supplied bytes. ``restore_json`` is the
safe alternative kept next to it so the contrast is visible in one file.
"""
import json
import pickle


def restore_blob(data):
    return pickle.loads(data)


def restore_json(data):
    return json.loads(data)


def blob_user(data):
    blob = restore_blob(data)
    return blob.get("user", "anonymous")
